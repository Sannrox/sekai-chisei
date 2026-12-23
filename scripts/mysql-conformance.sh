#!/usr/bin/env bash
# Runs the ignored MySQL change-capture tests against an ephemeral MySQL with
# a row-based log and a throwaway CA (#3597).
#
#   bash scripts/mysql-conformance.sh                        # Docker
#   bash scripts/mysql-conformance.sh <command> [args...]    # run <command> instead
#
# The runtime half needs Linux and is skipped elsewhere. Override:
# SEKAI_TEST_MYSQL_IMAGE.
set -euo pipefail

IMAGE="${SEKAI_TEST_MYSQL_IMAGE:-docker.io/library/mysql:8.4}"
CONTAINER="sekai-mysql-conformance-$$"
PASSWORD="sekai-test-$$"
command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required for the test CA" >&2; exit 1; }

CERTS="$(mktemp -d "${TMPDIR:-/tmp}/sekai-mysql-conformance.XXXXXX")"
cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$CERTS"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Config and extension files instead of -addext, so OpenSSL and LibreSSL
# both build the chain.
cat > "$CERTS/openssl.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = sekai-mysql-conformance-ca
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
CNF
cat > "$CERTS/server.ext" <<'EXT'
subjectAltName = DNS:localhost,IP:127.0.0.1
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
EXT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -config "$CERTS/openssl.cnf" -extensions v3_ca \
  -keyout "$CERTS/ca.key" -out "$CERTS/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -config "$CERTS/openssl.cnf" -subj "/CN=localhost" \
  -keyout "$CERTS/server.key" -out "$CERTS/server.csr" >/dev/null 2>&1
openssl x509 -req -days 1 -in "$CERTS/server.csr" -CA "$CERTS/ca.crt" \
  -CAkey "$CERTS/ca.key" -CAcreateserial -extfile "$CERTS/server.ext" \
  -out "$CERTS/server.crt" >/dev/null 2>&1

# Docker picks the host port, so two lanes on one machine never share one.
docker create --name "$CONTAINER" \
  --publish "127.0.0.1::3306" \
  --env "MYSQL_ROOT_PASSWORD=$PASSWORD" \
  --env MYSQL_DATABASE=sekai \
  --entrypoint sh \
  "$IMAGE" \
  -c 'cd /test-certs && install -o mysql -g mysql -m 600 ca.crt server.crt server.key /var/lib/mysql-files/ &&
      exec docker-entrypoint.sh mysqld \
        --server-id=1 \
        --gtid-mode=ON --enforce-gtid-consistency=ON \
        --binlog-row-metadata=FULL \
        --require-secure-transport=ON \
        --ssl-ca=/var/lib/mysql-files/ca.crt \
        --ssl-cert=/var/lib/mysql-files/server.crt \
        --ssl-key=/var/lib/mysql-files/server.key' >/dev/null
# Copied, not mounted: a Docker VM need not share the temporary directory.
docker cp "$CERTS" "$CONTAINER:/test-certs" >/dev/null
docker start "$CONTAINER" >/dev/null

# The entrypoint's temporary server has no TCP port, so an answer over TCP
# comes from the final one.
ready=0
for _ in $(seq 1 60); do
  if docker exec --env "MYSQL_PWD=$PASSWORD" "$CONTAINER" \
    mysql -h 127.0.0.1 -u root -e 'SELECT 1' >/dev/null 2>&1; then
    ready=1
    break
  fi
  # A server that exited or has no TLS never becomes ready; show why at once.
  [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER")" = true ] || break
  ! docker logs "$CONTAINER" 2>&1 | grep -c 'Failed to set up SSL' >/dev/null || break
  sleep 1
done
[ "$ready" = 1 ] || { docker logs "$CONTAINER" >&2; echo "MySQL did not become ready" >&2; exit 1; }

# A log file of the setup alone, which a test can purge under the others.
docker exec --env "MYSQL_PWD=$PASSWORD" "$CONTAINER" \
  mysql -h 127.0.0.1 -u root -e 'FLUSH BINARY LOGS'

port="$(docker port "$CONTAINER" 3306/tcp | sed -n 's/^127\.0\.0\.1://p')"
export SEKAI_TEST_MYSQL_URL="mysql://root:${PASSWORD}@127.0.0.1:${port}/sekai"
export SEKAI_TEST_MYSQL_CA_CERT="$CERTS/ca.crt"

if [ "$#" -gt 0 ]; then
  status=0
  "$@" || status=$?
  exit "$status"
fi

status=0
cargo build --locked -p sekai-change-capture --bin sekai-change-capture
target_dir="$(cargo metadata --locked --format-version 1 --no-deps |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
export SEKAI_TEST_CAPTURE_CHILD="$target_dir/debug/sekai-change-capture"
# One at a time: a statement-logged write in one test stops every feed that
# reads the server's log past it.
cargo test --locked -p sekai-change-capture --test mysql -- --ignored --test-threads=1 || status=$?
if [ "$(uname -s)" = Linux ]; then
  cargo test --locked --test it -- --ignored connector_runtime_mysql_capture || status=$?
fi
exit "$status"
