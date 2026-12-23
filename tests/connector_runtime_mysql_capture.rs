//! `mysql_capture` through the connector runtime against a real MySQL and
//! a serving plane (ADR 0170): the sandboxed child reads a resumable
//! snapshot, hands off to the feed at the transactions the server had
//! executed, and what the runtime read passes the ADR 0118 conformance
//! check. A child killed between two commits resumes without a gap or a
//! repeat; the Source's credential never reaches the plane.
//!
//! Linux only, ignored: needs `SEKAI_TEST_MYSQL_URL` for a TLS server with
//! a row-based log, `SEKAI_TEST_MYSQL_CA_CERT` for its CA, and
//! `SEKAI_TEST_CAPTURE_CHILD` for the built `sekai-change-capture`;
//! `scripts/mysql-conformance.sh` provides all three. Every test names its
//! own table, so runs against one server do not collide.
#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mysql::prelude::Queryable;
use mysql::{Conn, Opts, OptsBuilder, SslOpts};
use sekai_chisei::sekai::source::SourceSpec;
use sekai_chisei::sekai::source_type_descriptor::register_source_type_descriptor;
use sekai_client::ClientConfig;
use sekai_connector_runtime::capture::CaptureChild;
use sekai_connector_runtime::mysql_capture::{self, Capture};
use sekai_connector_runtime::{
    Connectors, CredentialBindings, Runtime, RuntimeOptions, SyncFailure,
};
use sekai_source_sdk::change_capture::{PositionFamily, assert_change_capture};
use sekai_source_sdk::{ConfigValue, MYSQL_CAPTURE_CONNECTOR, SourceConfig};

use crate::connector_runtime_effects::{NS, PRINCIPAL, Plane, plane_with};
use crate::connector_runtime_postgres_capture::{
    Dies, LEASE, Log, Read, Recording, assert_credential_absent, descriptor, events, plane_rows,
    source_of, sync, unique,
};

/// The test server, its CA and the built child.
struct Server {
    opts: Opts,
    ca: PathBuf,
    child: PathBuf,
}

impl Server {
    fn from_env() -> Self {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name}"));
        Self {
            opts: Opts::from_url(&var("SEKAI_TEST_MYSQL_URL")).unwrap(),
            ca: var("SEKAI_TEST_MYSQL_CA_CERT").into(),
            child: var("SEKAI_TEST_CAPTURE_CHILD").into(),
        }
    }

    fn admin(&self) -> Conn {
        let tls = SslOpts::default().with_root_cert_path(Some(self.ca.clone()));
        Conn::new(OptsBuilder::from_opts(self.opts.clone()).ssl_opts(tls)).unwrap()
    }

    /// A table of `id` and `name` holding ids 1 to `rows`.
    fn table(&self, prefix: &str, rows: u32) -> String {
        let table = unique(prefix);
        let values: Vec<_> = (1..=rows).map(|id| format!("({id}, 'v1')")).collect();
        let mut admin = self.admin();
        admin
            .query_drop(format!(
                "CREATE TABLE {table} (id INT PRIMARY KEY, name VARCHAR(20))"
            ))
            .unwrap();
        admin
            .query_drop(format!("INSERT INTO {table} VALUES {}", values.join(", ")))
            .unwrap();
        table
    }

    /// Runs each statement as a transaction of its own.
    fn execute(&self, table: &str, statements: &[&str]) {
        let mut admin = self.admin();
        for sql in statements {
            admin.query_drop(sql.replace("{t}", table)).unwrap();
        }
    }

    /// The table as `id` to `name`.
    fn rows(&self, table: &str) -> BTreeMap<String, String> {
        self.admin()
            .query(format!("SELECT CAST(id AS CHAR), name FROM {table}"))
            .unwrap()
            .into_iter()
            .collect()
    }

    fn endpoint(&self) -> String {
        format!(
            "{}:{}",
            self.opts.get_ip_or_hostname(),
            self.opts.get_tcp_port()
        )
    }

    fn password(&self) -> &str {
        self.opts.get_pass().expect("a password in the URL")
    }
}

async fn serving(server: &Server, table: &str) -> Plane {
    let text = |value: &str| ConfigValue::Text(value.into());
    let plane = plane_with(SourceSpec {
        connector_type: "mysql_capture".into(),
        connector_version: "1".into(),
        config: SourceConfig::from([
            ("endpoint".into(), text(&server.endpoint())),
            ("database".into(), text(server.opts.get_db_name().unwrap())),
            ("user".into(), text(server.opts.get_user().unwrap())),
            ("table".into(), text(table)),
            ("record_kind".into(), text("Order")),
            ("type_digest".into(), text(&descriptor().digest)),
        ]),
        credential_ref: "ops/db".into(),
        egress: vec![server.endpoint()],
        placement: BTreeMap::from([("zone".into(), "eu".into())]),
        every_ms: 60_000,
        owner: "team".into(),
        markings: Vec::new(),
        certification_id: String::new(),
    })
    .await;
    register_source_type_descriptor(&plane.db, PRINCIPAL, NS, &descriptor(), 1).unwrap();
    plane
}

/// A runtime serving the plane with `child`, dying as `dies` says. Its
/// password file is `password-<id>` in `dir`.
async fn runtime(
    server: &Server,
    child: &Path,
    plane: &Plane,
    id: &str,
    log: &Log,
    dies: Dies,
    dir: &Path,
) -> Runtime {
    let ca_pem = std::fs::read_to_string(&server.ca).unwrap();
    let capture = Capture::new(CaptureChild::at(child.to_owned()), Some(ca_pem));
    let log = log.clone();
    let connectors = Connectors::default().with(&MYSQL_CAPTURE_CONNECTOR, move |prepared| {
        Ok(Box::new(Recording {
            inner: mysql_capture::open(prepared, &capture)?,
            log: log.clone(),
            dies,
        }))
    });
    let password = dir.join(format!("password-{id}"));
    std::fs::write(&password, server.password()).unwrap();
    let bindings: CredentialBindings = serde_json::from_value(serde_json::json!({
        "ops/db": {
            "namespaces": [NS],
            "destinations": [server.endpoint()],
            "slots": { "password": { "file": password } }
        }
    }))
    .unwrap();
    let runtime = Runtime::connect(
        ClientConfig::new(&plane.endpoint, PRINCIPAL).with_default_timeout(Duration::from_secs(30)),
        &[NS.to_string()],
        RuntimeOptions {
            runtime_id: id.into(),
            labels: BTreeMap::from([("zone".into(), "eu".into())]),
            lease: LEASE,
        },
        bindings,
        connectors,
    )
    .await
    .unwrap();
    runtime.register().await.unwrap();
    runtime
}

/// The changes the runtimes read, as `(id, name or none when deleted)`.
fn changes(log: &Log) -> Vec<(String, Option<String>)> {
    let log = log.lock().unwrap();
    log.iter()
        .filter_map(|read| match read {
            Read::Changes(page) => Some(&page.records),
            Read::Snapshot(_) => None,
        })
        .flatten()
        .map(|record| {
            let name = record.properties.get("name").map(|name| name.as_cell());
            (record.external_id.clone(), name)
        })
        .collect()
}

/// A snapshot interrupted after its first page resumes in another runtime
/// from the plane's cursor, and the feed replays what changed since it
/// began: an insert, an update and a delete are one change each, in commit
/// order. The stream the runtimes read passes the conformance check.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
async fn mysql_capture_snapshot_resumes_and_hands_off_to_the_feed() {
    let server = Server::from_env();
    let table = server.table("rt_items", 1200);
    let plane = serving(&server, &table).await;
    let dir = tempfile::tempdir().unwrap();
    let log = Log::default();

    let dies = Dies::AfterPages(1);
    let first = runtime(
        &server,
        &server.child,
        &plane,
        "eu-1",
        &log,
        dies,
        dir.path(),
    )
    .await;
    assert_eq!(sync(&plane, &first, 1).await, Err(SyncFailure::Unavailable));
    assert_eq!(plane_rows(&plane, 2000).len(), 500);
    drop(first);

    server.execute(
        &table,
        &[
            "INSERT INTO {t} VALUES (1300, 'v1')",
            "UPDATE {t} SET name = 'v2' WHERE id = 700",
            "DELETE FROM {t} WHERE id = 10",
            "UPDATE {t} SET id = 2000 WHERE id = 5",
        ],
    );

    let second = runtime(
        &server,
        &server.child,
        &plane,
        "eu-2",
        &log,
        Dies::Never,
        dir.path(),
    )
    .await;
    assert_eq!(sync(&plane, &second, 2).await, Ok(()));
    assert_eq!(plane_rows(&plane, 2000), server.rows(&table));
    let change = |id: &str, name: Option<&str>| (id.to_owned(), name.map(str::to_owned));
    assert_eq!(
        changes(&log),
        [
            change("1300", Some("v1")),
            change("700", Some("v2")),
            change("10", None),
            change("5", None),
            change("2000", Some("v1")),
        ]
    );

    let read = log.lock().unwrap().clone();
    // The set executed after each transaction, grown one by one.
    let executed = RefCell::new((String::new(), String::new()));
    let events = events(
        &read,
        |cursor| {
            let set = cursor.split('/').nth(1).unwrap().to_owned();
            executed.borrow_mut().0 = set.clone();
            set
        },
        |gtid| {
            let (set, last) = &mut *executed.borrow_mut();
            if last != gtid {
                *set = format!("{set},{gtid}");
                *last = gtid.to_owned();
            }
            set.clone()
        },
    );
    let summary = assert_change_capture(
        PositionFamily::MysqlGtidSet,
        &BTreeMap::from([("Order".into(), vec!["id".into()])]),
        None,
        &events,
    )
    .unwrap();
    assert_eq!((summary.generations, summary.transactions), (1, 4));

    // Rows that change more than once between two syncs, in one
    // transaction or several, arrive as every change in order.
    log.lock().unwrap().clear();
    server.execute(
        &table,
        &[
            "UPDATE {t} SET name = 'v3' WHERE id = 1",
            "UPDATE {t} SET name = 'v4' WHERE id = 1",
            "INSERT INTO {t} VALUES (1400, 'v1')",
            "DELETE FROM {t} WHERE id = 1400",
        ],
    );
    let mut admin = server.admin();
    for sql in [
        "BEGIN".to_owned(),
        format!("UPDATE {table} SET name = 'v5' WHERE id = 1"),
        format!("UPDATE {table} SET name = 'v6' WHERE id = 1"),
        "COMMIT".to_owned(),
    ] {
        admin.query_drop(sql).unwrap();
    }
    assert_eq!(sync(&plane, &second, 3).await, Ok(()));
    assert_eq!(
        changes(&log),
        [
            change("1", Some("v3")),
            change("1", Some("v4")),
            change("1400", Some("v1")),
            change("1400", None),
            change("1", Some("v5")),
            change("1", Some("v6")),
        ]
    );
    assert_eq!(plane_rows(&plane, 2000), server.rows(&table));
}

/// Runs the real child in its own process, and kills it once it has
/// written the first commit of its first change page.
const KILLED_ONCE: &str = r#"#!/bin/bash
here="$(dirname "$0")"
if [ "$1" = changes ] && mkdir "$here/killed" 2>/dev/null; then
  bash -c 'echo $$ > "$0/pid"; exec "$1" "${@:2}"' "$here" "$REAL" "$@" |
    while IFS= read -r line; do
      printf '%s\n' "$line"
      case "$line" in *'"kind":"commit"'*)
        kill -KILL "$(cat "$here/pid")"
        kill -KILL $$
      esac
    done
fi
exec "$REAL" "$@"
"#;

/// A child killed between two commits is restarted from the plane's
/// cursor: every change after it is read once, in order.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
async fn mysql_capture_resumes_after_a_child_killed_between_two_commits() {
    let server = Server::from_env();
    let table = server.table("rt_kill", 2);
    let plane = serving(&server, &table).await;
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("child");
    let script = KILLED_ONCE.replace("$REAL", server.child.to_str().unwrap());
    std::fs::write(&child, script).unwrap();
    std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
    let log = Log::default();
    let runtime = runtime(
        &server,
        &child,
        &plane,
        "eu-1",
        &log,
        Dies::Never,
        dir.path(),
    )
    .await;

    // The snapshot's sync ends with the feed's first page, which has no
    // commit to be killed at; start over so the next one is.
    assert_eq!(sync(&plane, &runtime, 1).await, Ok(()));
    let _ = std::fs::remove_dir(dir.path().join("killed"));
    let _ = std::fs::remove_file(dir.path().join("pid"));

    server.execute(
        &table,
        &[
            "INSERT INTO {t} VALUES (3, 'v1')",
            "UPDATE {t} SET name = 'v2' WHERE id = 1",
            "DELETE FROM {t} WHERE id = 2",
        ],
    );
    assert_eq!(sync(&plane, &runtime, 2).await, Ok(()));
    assert!(dir.path().join("pid").exists(), "the child was not killed");
    let change = |id: &str, name: Option<&str>| (id.to_owned(), name.map(str::to_owned));
    assert_eq!(
        changes(&log),
        [
            change("3", Some("v1")),
            change("1", Some("v2")),
            change("2", None)
        ]
    );
    assert_eq!(plane_rows(&plane, 3), server.rows(&table));
}

/// A refused password, then a successful sync, never writes the Source's
/// credential into plane records, the recorded failure or the pages read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
async fn mysql_capture_never_writes_the_credential_to_the_plane() {
    let server = Server::from_env();
    let table = server.table("rt_cred", 1);
    let plane = serving(&server, &table).await;
    let dir = tempfile::tempdir().unwrap();
    let log = Log::default();
    let runtime = runtime(
        &server,
        &server.child,
        &plane,
        "eu-1",
        &log,
        Dies::Never,
        dir.path(),
    )
    .await;
    let password_file = dir.path().join("password-eu-1");
    let refused = unique("refused");

    std::fs::write(&password_file, &refused).unwrap();
    assert_eq!(
        sync(&plane, &runtime, 1).await,
        Err(SyncFailure::AuthFailed)
    );
    assert_eq!(source_of(&plane).sync.last_failure, "auth_failed");
    std::fs::write(&password_file, server.password()).unwrap();
    assert_eq!(sync(&plane, &runtime, 2).await, Ok(()));
    assert_eq!(plane_rows(&plane, 1), server.rows(&table));

    let read = format!("{:?}", log.lock().unwrap());
    for credential in [server.password(), &refused] {
        assert_credential_absent(&plane, credential, &[&read]);
    }
}
