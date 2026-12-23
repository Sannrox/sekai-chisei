# Kubernetes on minikube through Tenkai

Plain manifests under `deploy/kubernetes/manifests/` deploy a single-replica
StatefulSet with SQLite on a PVC, a Service, TLS from Secret `sekai-chisei-tls`,
and HTTP probes on the ops port. The product file
`deploy/kubernetes/tenkai.toml` uses the `kubernetes-inprocess` executor
(server-side apply, field manager `tenkai`, health from every workload).
Helm, PostgreSQL, and extra replicas of the plane are out of scope.

The Apple `container` product at `deploy/tenkai.toml` is a separate packaging
path. Use one or the other for a given environment.

## Prerequisites

- minikube with a reachable API
- `tenkaictl` with `tenkai_executor::install()` (the usual binary)
- An environment-scoped kubeconfig **file path** (not a kubeconfig blob in
  Tenkai state). Tenkai refuses implicit in-cluster discovery for this executor.

```bash
minikube start --driver=docker
export TENKAI_SOFTWARE_EXECUTOR=kubernetes-inprocess
```

## TLS secret

Non-loopback binds require TLS. Create a certificate Secret in the Tenkai
environment namespace (the environment name is the namespace) before apply.
The manifests mount `sekai-chisei-tls` at `/tls` as `tls.crt` and `tls.key`.

```bash
# Replace `local` with the Tenkai environment name if it differs.
kubectl create namespace local --dry-run=client -o yaml | kubectl apply -f -
openssl req -x509 -nodes -newkey rsa:2048 -days 30 \
  -keyout tls.key -out tls.crt -subj "/CN=sekai-chisei" \
  -addext "subjectAltName=DNS:sekai-chisei,DNS:sekai-chisei.local.svc,DNS:sekai-chisei.local.svc.cluster.local"
kubectl -n local create secret tls sekai-chisei-tls \
  --cert=tls.crt --key=tls.key
# Keep tls.crt if clients need SEKAI_TLS_CA. Remove tls.key.
# Client certificates are optional: see "Caller trust secret" below.
rm tls.key
```

## Ezu adapter

The product optionally requires `ezu.query` and `ezu.events`. Tenkai writes
ConfigMap `tenkai-dependencies-<instance>` (key `tenkai-dependencies.json`).
The adapter mounts it at `/etc/tenkai/tenkai-dependencies.json` and re-reads
it so a later Ezu engine starts work. Both contracts present: two replicas
run feeds and bindings, fenced by plane leases, and `/readyz` is ready only
when the process can reach the plane and Ezu. Otherwise `/readyz` is idle
and the core StatefulSet is unchanged.

Create Secret `sekai-chisei-ezu` in the environment namespace before the
adapter does work. It holds `EZU_URL`, `EZU_TOKEN`, and `SEKAI_CREDENTIAL`
(the adapter service principal). Those keys never go in values or a
ConfigMap. Feeds and bindings are ConfigMap `sekai-ezu-adapter`.

```bash
kubectl -n local create secret generic sekai-chisei-ezu \
  --from-literal=EZU_URL=http://ezu.local.svc:7600 \
  --from-file=EZU_TOKEN=ezu.token \
  --from-file=SEKAI_CREDENTIAL=adapter.token
# The adapter reads the Secret at start: restart it after changing it.
kubectl -n local rollout restart deployment/sekai-ezu-adapter
```

The adapter principal needs Write on the namespace for cursor objects, read
on the bound kinds, and, for fence events, `action_types` for the bound
Action type. Issue its token with `sekaictl admin access credential create`
as the service principal.

## Gateway secret (optional)

Native execution can send `openai` and `anthropic` calls through the gateway
([Native execution through the gateway](gateway.md#native-execution-through-the-gateway)).
The StatefulSet reads `CHISEI_GATEWAY_KEY`, `CHISEI_GATEWAY_URL`, and
`CHISEI_GATEWAY_PROVIDED_PROVIDERS` from the optional Secret
`sekai-chisei-gateway`, one key per variable. Without the Secret, or without a
key, that variable stays unset and the server starts as before.

```bash
kubectl -n local create secret generic sekai-chisei-gateway \
  --from-literal=CHISEI_GATEWAY_URL=http://chisei-gateway.local.svc:8788 \
  --from-literal=CHISEI_GATEWAY_PROVIDED_PROVIDERS=openai,anthropic \
  --from-file=CHISEI_GATEWAY_KEY=gateway.key
# Environment variables are read at start: restart the pod after changing it.
kubectl -n local rollout restart statefulset/sekai-chisei
```

## Caller trust secret (optional)

A deployment whose callers present client certificates or signed identity
assertions keeps those settings in the optional Secret
`sekai-chisei-caller-trust`. A patched StatefulSet loses them on the next
apply; the Secret does not. The StatefulSet reads one key per variable:
`SEKAI_TLS_CLIENT_CA`, `SEKAI_ASSERTION_ISSUER`, `SEKAI_ASSERTION_AUDIENCE`,
`SEKAI_ASSERTION_HMAC_KEY`, `SEKAI_ASSERTION_ED25519_KEYS`, and
`SEKAI_ASSERTION_ACCEPT_HMAC` ([Configuration](configuration.md)).

`SEKAI_TLS_CLIENT_CA` is a file path. Put the CA PEM in the key
`client-ca.crt` of the same Secret; it is mounted at
`/caller-trust/client-ca.crt`.

```bash
kubectl -n local create secret generic sekai-chisei-caller-trust \
  --from-literal=SEKAI_TLS_CLIENT_CA=/caller-trust/client-ca.crt \
  --from-file=client-ca.crt=client-ca.pem \
  --from-literal=SEKAI_ASSERTION_ISSUER=https://issuer.example \
  --from-literal=SEKAI_ASSERTION_AUDIENCE=https://sekai.example \
  --from-file=SEKAI_ASSERTION_HMAC_KEY=assertion.key
# Environment variables are read at start: restart the pod after changing it.
kubectl -n local rollout restart statefulset/sekai-chisei
```

An inconsistent Secret stops the pod at startup: a partial assertion
configuration, or, once the pod serves TCP, `SEKAI_TLS_CLIENT_CA` without
`client-ca.crt`. Without the Secret every variable stays unset and the server
starts as before, so deleting the Secret turns client certificates and
assertions off at the next restart.

If these variables were patched onto the StatefulSet as literal values, the
apply can fail with `valueFrom: ... may not be specified when value is not
empty`. Create the Secret, then remove the patch while no pod runs, so the
server never starts without the settings. The next apply restores the replica:

```bash
kubectl -n local scale statefulset/sekai-chisei --replicas=0
# Name every patched variable, each with a trailing dash.
kubectl -n local set env statefulset/sekai-chisei \
  SEKAI_TLS_CLIENT_CA- SEKAI_ASSERTION_ISSUER- SEKAI_ASSERTION_AUDIENCE- \
  SEKAI_ASSERTION_HMAC_KEY- SEKAI_ASSERTION_ED25519_KEYS- \
  SEKAI_ASSERTION_ACCEPT_HMAC-
```

## Publish and apply

Point Tenkai at a kubeconfig file, then publish the Kubernetes product. Unsigned
development apply is limited to the built-in `local` environment.

The product declares a compatibility profile that provides Chisei's RPC
contracts to dependents ([contract versions](../RELEASING.md#contract-versions)).
Tenkai plans it only with an observation of its component recorded within the
last day. After publish, put the release digest, the pin from the profile at
the end of `deploy/kubernetes/tenkai.toml`, and the observation time into
`observation.json`:

```json
{
  "version": 1,
  "environment": "local",
  "release_digest": "<published release digest>",
  "observed_at_ms": 1790000000000,
  "components": {
    "sekai-chisei": {
      "pin": { "kind": "digest", "value": "<pin value from tenkai.toml>" },
      "provides": { "chisei.admin-rpc": "1.1.0", "chisei.enterprise-rpc": "1.0.0" }
    }
  },
  "contracts": {},
  "capabilities": [],
  "schema_version": null,
  "migration": "stable"
}
```

```bash
tenkaictl env cluster-config set local /path/to/kubeconfig
tenkaictl publish deploy/kubernetes/tenkai.toml --allow-unsigned-development
tenkaictl env compatibility record local observation.json
tenkaictl env compatibility check local sekai-chisei@3.1.0
tenkaictl promote sekai-chisei@3.1.0 stable
tenkaictl env subscribe local sekai-chisei=stable
PLAN=$(tenkaictl plan --env local | sed -n 's/^plan id: //p')
tenkaictl apply "$PLAN" \
  --allow-unapproved-development \
  --development-reason "local minikube sekai-chisei"
```

Wait until the StatefulSet is available and ops health is green:

```bash
kubectl -n local rollout status statefulset/sekai-chisei --timeout=120s
kubectl -n local get pods,svc,pvc
# From inside the cluster network, ops is HTTP on 9464; gRPC is TLS on 50051;
# the HTTP projection and POST /mcp are TLS on 50080 once TCP binds.
```

The image keeps `SEKAI_SOCKET=/data/sekai.sock` on the PVC. First boot is
UDS-only: authenticated TCP stays off until a durable principal credential
exists. After the pod is Ready, create one inside the pod, then restart so
TCP binds with TLS:

```bash
kubectl -n local exec statefulset/sekai-chisei -- \
  sekaictl admin access credential create operator
kubectl -n local rollout restart statefulset/sekai-chisei
kubectl -n local rollout status statefulset/sekai-chisei --timeout=120s
# Clients: authorization Bearer <token>, SEKAI_TLS_CA pointing at tls.crt,
# and the in-cluster Service DNS on port 50051.
```

A probe failure refuses apply health. Tenkai then restores the previous
release (expect `phase=health` and often `phase=restore` in the error). That is
the same rollback path as Tenkai's minikube dogfood: publish a version whose
image or probe cannot become Available, apply it, and confirm the prior
revision is restored.

## Tear down

```bash
tenkaictl env unsubscribe local sekai-chisei
# or remove the environment workload through the usual Tenkai uninstall path
kubectl -n local delete secret sekai-chisei-tls --ignore-not-found
kubectl -n local delete secret sekai-chisei-gateway --ignore-not-found
kubectl -n local delete secret sekai-chisei-caller-trust --ignore-not-found
kubectl -n local delete secret sekai-chisei-ezu --ignore-not-found
```
