//! The MySQL family against a real server, in process and without the
//! sandbox (which `sandbox.rs` proves on Linux). Needs
//! `SEKAI_TEST_MYSQL_URL` for a TLS server with a row-based log and
//! `SEKAI_TEST_MYSQL_CA_CERT` for its CA; `scripts/mysql-conformance.sh`
//! provides both. Every test names its own tables and accounts, so runs
//! against one server do not collide; a test only sees the others'
//! transactions as ones that do not touch its table.

use std::collections::BTreeMap;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use mysql::prelude::Queryable;
use mysql::{Conn, Opts, OptsBuilder, SslOpts};
use sekai_change_capture::mysql as capture;
use sekai_change_capture::mysql::{Refusal, Settings};
use sekai_change_capture::output::Line as OutputLine;
use sekai_change_capture::replication::RowOp;

type Line = OutputLine<String>;
type Values = BTreeMap<String, Option<String>>;
type Mode = fn(&mut capture::Session, &Settings, &mut Vec<u8>) -> Result<(), Refusal>;

struct Server {
    opts: Opts,
    ca_path: String,
}

impl Server {
    fn from_env() -> Self {
        let url = std::env::var("SEKAI_TEST_MYSQL_URL").expect("SEKAI_TEST_MYSQL_URL");
        Self {
            opts: Opts::from_url(&url).unwrap(),
            ca_path: std::env::var("SEKAI_TEST_MYSQL_CA_CERT").expect("SEKAI_TEST_MYSQL_CA_CERT"),
        }
    }

    fn admin(&self) -> Conn {
        let tls = SslOpts::default().with_root_cert_path(Some(PathBuf::from(&self.ca_path)));
        Conn::new(OptsBuilder::from_opts(self.opts.clone()).ssl_opts(tls)).unwrap()
    }

    fn settings(&self, table: &str) -> Settings {
        Settings {
            server_name: self.opts.get_ip_or_hostname().into(),
            user: self.opts.get_user().unwrap().into(),
            database: self.opts.get_db_name().unwrap().into(),
            table: table.into(),
            ca_pem: Some(std::fs::read_to_string(&self.ca_path).unwrap()),
            position: None,
            key: None,
            max_commits: 100,
            max_rows: 100,
            stale_after_secs: 3600,
        }
    }

    /// A session as the runtime opens it: dialed here, then handed over.
    fn session(&self, settings: &Settings, password: &str) -> Result<capture::Session, Refusal> {
        let address = (
            self.opts.get_ip_or_hostname().to_string(),
            self.opts.get_tcp_port(),
        );
        capture::connect(TcpStream::connect(address).unwrap(), settings, password)
    }

    fn run(&self, settings: &Settings, mode: Mode) -> Result<Vec<Line>, Refusal> {
        let mut session = self.session(settings, self.opts.get_pass().unwrap())?;
        let mut out = Vec::new();
        mode(&mut session, settings, &mut out)?;
        Ok(String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| Line::parse(line).unwrap())
            .collect())
    }

    fn changes(&self, settings: &Settings) -> Result<Vec<Line>, Refusal> {
        self.run(settings, capture::changes)
    }

    fn snapshot(&self, settings: &Settings) -> Result<Vec<Line>, Refusal> {
        self.run(settings, capture::snapshot)
    }

    fn check(&self, settings: &Settings, password: &str) -> Result<(), Refusal> {
        capture::check(&mut self.session(settings, password)?, settings)
    }

    /// The settings of a feed that starts now.
    fn feed(&self, table: &str) -> Settings {
        let position: String = self
            .admin()
            .query_first("SELECT @@GLOBAL.gtid_executed")
            .unwrap()
            .unwrap();
        Settings {
            position: Some(position),
            ..self.settings(table)
        }
    }
}

fn unique(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{}_{nanos}_{next}", std::process::id())
}

fn values(pairs: &[(&str, &str)]) -> Values {
    pairs
        .iter()
        .map(|(name, value)| ((*name).into(), Some((*value).into())))
        .collect()
}

/// The page's changes as `(op, key, row)`, and the position after each
/// commit.
fn changed(lines: &[Line]) -> (Vec<(RowOp, Values, Values)>, Vec<String>) {
    let (mut changes, mut ends) = (Vec::new(), Vec::new());
    for line in lines {
        match line {
            Line::Change { op, key, row, .. } => changes.push((*op, key.clone(), row.clone())),
            Line::Commit { end_lsn, .. } => ends.push(end_lsn.clone()),
            _ => {}
        }
    }
    (changes, ends)
}

#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn changes_arrive_in_commit_order_and_resume_after_any_commit() {
    let server = Server::from_env();
    let (items, other) = (unique("items"), unique("other"));
    let mut admin = server.admin();
    for table in [&items, &other] {
        admin
            .query_drop(format!(
                "CREATE TABLE {table} (id INT PRIMARY KEY, name VARCHAR(20))"
            ))
            .unwrap();
    }
    let feed = server.feed(&items);
    for sql in [
        "INSERT INTO items VALUES (1, 'a')",
        "INSERT INTO other VALUES (1, 'x')",
        "BEGIN",
        "INSERT INTO other VALUES (2, 'y')",
        "INSERT INTO items VALUES (2, 'b'), (3, NULL)",
        "UPDATE items SET name = 'c' WHERE id = 1",
        "COMMIT",
        "UPDATE items SET id = 9 WHERE id = 2",
        "BEGIN",
        "INSERT INTO items VALUES (50, 'never')",
        "ROLLBACK",
        "SET SESSION binlog_transaction_compression = ON",
        "DELETE FROM items WHERE id = 1",
    ] {
        let sql = sql.replace("items", &items).replace("other", &other);
        admin.query_drop(sql).unwrap();
    }

    let lines = server.changes(&feed).unwrap();
    assert!(matches!(lines.last(), Some(Line::CaughtUp { .. })));
    let (changes, ends) = changed(&lines);
    let row = |id: &str, name: &str| values(&[("id", id), ("name", name)]);
    let id = |id: &str| values(&[("id", id)]);
    let mut nameless = id("3");
    nameless.insert("name".into(), None);
    let expected = vec![
        (RowOp::Insert, id("1"), row("1", "a")),
        (RowOp::Insert, id("2"), row("2", "b")),
        (RowOp::Insert, id("3"), nameless),
        (RowOp::Update, id("1"), row("1", "c")),
        (RowOp::Update, id("2"), row("9", "b")),
        (RowOp::Delete, id("1"), Values::new()),
    ];
    assert_eq!(changes, expected);
    assert_eq!(ends.len(), 4);
    let indexes: Vec<_> = lines
        .iter()
        .filter_map(|line| match line {
            Line::Change { index, .. } => Some(*index),
            _ => None,
        })
        .collect();
    assert_eq!(indexes, [0, 0, 1, 2, 0, 0]);

    // A restart after any commit reads exactly the rest.
    for (end, rest) in ends.iter().zip([1, 4, 5, 6]) {
        let resumed = Settings {
            position: Some(end.clone()),
            ..feed.clone()
        };
        let (changes, _) = changed(&server.changes(&resumed).unwrap());
        assert_eq!(changes, expected[rest..]);
    }

    // One transaction a page, each from the position the last one gave.
    let mut paged = Settings {
        max_commits: 1,
        ..feed
    };
    let mut read = Vec::new();
    for _ in 0..4 {
        let (changes, ends) = changed(&server.changes(&paged).unwrap());
        read.extend(changes);
        paged.position = ends.last().cloned();
    }
    assert_eq!(read, expected);
}

/// The two ways a value reaches the plane write it the same: what a
/// snapshot reads is what the log's row says, for every column type.
#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn a_snapshot_and_the_feed_write_every_type_the_same() {
    let server = Server::from_env();
    let table = unique("kinds");
    let mut admin = server.admin();
    admin
        .query_drop(format!(
            "CREATE TABLE {table} (
              id BIGINT UNSIGNED, bin BINARY(4), PRIMARY KEY (id, bin),
              t TINYINT, tu TINYINT UNSIGNED, b BOOL, s SMALLINT, su SMALLINT UNSIGNED,
              m MEDIUMINT, mu MEDIUMINT UNSIGNED, i INT, iu INT UNSIGNED, z INT(8) ZEROFILL,
              l BIGINT, lu BIGINT UNSIGNED, d DECIMAL(20,4), du DECIMAL(5,0) UNSIGNED,
              dz DECIMAL(8,2) ZEROFILL, f FLOAT, g DOUBLE,
              c CHAR(5), v VARCHAR(300), a VARCHAR(10) CHARACTER SET ascii, x TEXT, lt LONGTEXT,
              vb VARBINARY(10), bl BLOB, bits BIT(12), bit1 BIT(1),
              e ENUM('one', 'two,three', 'vier'), st SET('a','b','c','d','e','f','g','h','ü'),
              da DATE, dt DATETIME, dt3 DATETIME(3), ts TIMESTAMP NULL, ts6 TIMESTAMP(6) NULL,
              ti TIME, ti2 TIME(2), y YEAR, j JSON, p POINT,
              gv INT GENERATED ALWAYS AS (i + 1) VIRTUAL, gs INT GENERATED ALWAYS AS (i + 2) STORED,
              hidden INT INVISIBLE DEFAULT 7, `odd ``name` INT,
              after_year INT UNSIGNED DEFAULT 4294967295, wide DECIMAL(65,30) DEFAULT -0.5,
              cl CHAR(255) DEFAULT 'long', INDEX ((i * 2)),
              INDEX ((CAST(j->'$.k' AS UNSIGNED ARRAY)))
            ) CHARACTER SET utf8mb4"
        ))
        .unwrap();
    admin
        .query_drop("SET SESSION sql_mode = '', time_zone = '+03:00'")
        .unwrap();
    let feed = server.feed(&table);
    let columns = "id, bin, t, tu, b, s, su, m, mu, i, iu, z, l, lu, d, du, dz, f, g, c, v, a, x, \
                   lt, vb, bl, bits, bit1, e, st, da, dt, dt3, ts, ts6, ti, ti2, y, j, p, `odd ``name`";
    for row in [
        "0, '', 0, 0, false, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, '', '', '', '', '', '', '', \
         0, 0, '', '', '0000-00-00', '0000-00-00 00:00:00', '0000-00-00', '0000-00-00 00:00:00', \
         '0000-00-00 00:00:00', '00:00:00', '00:00:00', 0, 'null', POINT(0, 0), 0",
        "18446744073709551615, x'01020000', -128, 255, true, -32768, 65535, -8388608, 16777215, \
         -2147483648, 4294967295, 42, -9223372036854775808, 18446744073709551615, \
         -1234567890123456.7891, 99999, 12.5, 3.4028235e38, 1.7976931348623157e308, 'ab  ', \
         REPEAT('ü', 300), 'ascii', '\\'\\\\\\n', REPEAT('x', 70000), x'00ff00', x'ff00', b'101000000001', 1, \
         'two,three', 'a,c,ü', '9999-12-31', '9999-12-31 23:59:59', '2024-02-29 12:34:56.789', \
         '2024-02-29 02:00:00', '2038-01-19 05:14:07.999999', '838:59:59', '-01:02:03.40', 2155, \
         '{\"b\": [1, 1.0, 1.10, -5, 18446744073709551615, 1e300, true, null, \"ü\"], \"aa\": {}}', \
         POINT(1.5, -2), -1",
        "7, x'ff', 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0.5, 1, 0.01, 0.1, 0.1, 'x', 'y', 'z', 'w', \
         'u', 'raw', 'raw', 5, 0, 'one', 'h', '1000-01-01', '1000-01-01 00:00:00', \
         '1970-01-01 00:00:00.001', '1970-01-02 00:00:00', '2000-01-01 00:00:00.5', '-00:00:01', \
         '100:00:00.05', 1901, JSON_ARRAY(CAST('2024-01-02 03:04:05.6' AS DATETIME(6)), \
         CAST('2024-01-02' AS DATE), CAST('-10:11:12' AS TIME), CAST(1.10 AS DECIMAL(5,2)), \
         CAST(5 AS DECIMAL(5,0)), x'ff00', 0.1, 123456789012345678901234567890), POINT(1e-9, 180), 3",
        "8, '', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, \
         NULL, 16777216, -0.0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, \
         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL",
    ] {
        admin
            .query_drop(format!("INSERT INTO {table} ({columns}) VALUES ({row})"))
            .unwrap();
    }
    let lines = server.changes(&feed).unwrap();
    let mut logged: Vec<_> = changed(&lines).0;
    let read: Vec<_> = server
        .snapshot(&server.settings(&table))
        .unwrap()
        .into_iter()
        .filter_map(|line| match line {
            Line::Row { key, row } => Some((key, row)),
            _ => None,
        })
        .collect();
    assert_eq!(read.len(), 4);
    let mut different = Vec::new();
    for (key, row) in &read {
        let at = logged
            .iter()
            .position(|(_, logged, _)| logged == key)
            .unwrap_or_else(|| panic!("{key:?} not among {:?}", logged));
        let (_, _, logged) = logged.remove(at);
        assert_eq!(
            logged.keys().collect::<Vec<_>>(),
            row.keys().collect::<Vec<_>>()
        );
        for (column, value) in row {
            if logged[column] != *value {
                different.push((column.clone(), value.clone(), logged[column].clone()));
            }
        }
    }
    assert_eq!(different, []);
    // And the text is the value, not only the same twice.
    let row = &read
        .iter()
        .find(|(key, _)| key["id"].as_deref() == Some("7"))
        .unwrap()
        .1;
    for (column, text) in [
        ("bin", "0xff000000"),
        ("d", "0.5000"),
        ("dz", "0.01"),
        ("f", "0.1"),
        ("bits", "5"),
        ("ts", "1970-01-01 21:00:00"),
        ("ti", "-00:00:01"),
        ("ti2", "100:00:00.05"),
        ("st", "h"),
        ("vb", "0x726177"),
        ("hidden", "7"),
        ("gs", "3"),
        ("after_year", "4294967295"),
        ("wide", "-0.500000000000000000000000000000"),
    ] {
        assert_eq!(row[column].as_deref(), Some(text), "{column}");
    }
}

#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn a_snapshot_pages_through_the_table_and_the_feed_starts_at_its_position() {
    let server = Server::from_env();
    let table = unique("pages");
    let mut admin = server.admin();
    admin
        .query_drop(format!(
            "CREATE TABLE {table} (z VARCHAR(10), a INT, n INT, PRIMARY KEY (z, a))"
        ))
        .unwrap();
    let mut settings = Settings {
        max_rows: 2,
        ..server.settings(&table)
    };
    assert_eq!(server.snapshot(&settings), Err(Refusal("table_empty")));
    admin
        .query_drop(format!(
            "INSERT INTO {table} VALUES ('a', 1, 0), ('A', 2, 0), ('b', 1, 0), ('b', 2, 0), ('ü', -1, 0)"
        ))
        .unwrap();

    let mut keys = Vec::new();
    loop {
        let lines = server.snapshot(&settings).unwrap();
        let Line::SnapshotAt { lsn } = &lines[0] else {
            panic!("{lines:?}");
        };
        assert!(settings.position.as_ref().is_none_or(|at| at == lsn));
        if settings.position.is_none() {
            // Behind the rows already read: only the feed carries it.
            admin
                .query_drop(format!("UPDATE {table} SET n = 1 WHERE z = 'a' AND a = 1"))
                .unwrap();
        }
        settings.position = Some(lsn.clone());
        for line in &lines {
            if let Line::Row { key, .. } = line {
                let value = |name: &str| key[name].clone().unwrap();
                settings.key = Some(vec![value("a"), value("z")]);
                keys.push(value("z") + &value("a"));
            }
        }
        if lines.last() == Some(&Line::SnapshotEnd { complete: true }) {
            break;
        }
    }
    assert_eq!(keys, ["a1", "A2", "b1", "b2", "ü-1"]);
    let (changes, _) = changed(&server.changes(&settings).unwrap());
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].2["n"].as_deref(), Some("1"));

    // Nothing follows the last key: its row again, then its deletion.
    let again = server.snapshot(&settings).unwrap();
    assert!(matches!(&again[1], Line::Row { key, .. } if key["a"].as_deref() == Some("-1")));
    admin
        .query_drop(format!("DELETE FROM {table} WHERE a = -1"))
        .unwrap();
    let gone = server.snapshot(&settings).unwrap();
    assert_eq!(
        gone[1],
        Line::Gone {
            key: values(&[("a", "-1"), ("z", "ü")])
        }
    );
}

/// A table no one writes must not hold the position back until the server
/// purges the log it needs.
#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn a_quiet_tables_position_moves_past_other_tables_transactions() {
    let server = Server::from_env();
    let (quiet, busy) = (unique("quiet"), unique("busy"));
    let mut admin = server.admin();
    for table in [&quiet, &busy] {
        admin
            .query_drop(format!("CREATE TABLE {table} (id INT PRIMARY KEY, n INT)"))
            .unwrap();
    }
    admin
        .query_drop(format!("INSERT INTO {quiet} VALUES (1, 5)"))
        .unwrap();
    let feed = Settings {
        key: Some(vec!["1".into()]),
        ..server.feed(&quiet)
    };
    admin
        .query_drop(format!("INSERT INTO {busy} VALUES (1, 5)"))
        .unwrap();

    // Recent transactions wait.
    let lines = server.changes(&feed).unwrap();
    assert!(matches!(lines.as_slice(), [Line::CaughtUp { .. }]));

    let stale = Settings {
        stale_after_secs: 0,
        ..feed
    };
    let lines = server.changes(&stale).unwrap();
    let [
        Line::Row { key, row },
        Line::Commit { end_lsn, .. },
        Line::CaughtUp { .. },
    ] = lines.as_slice()
    else {
        panic!("{lines:?}");
    };
    assert_eq!(key, &values(&[("id", "1")]));
    assert_eq!(row, &values(&[("id", "1"), ("n", "5")]));
    assert_ne!(Some(end_lsn), stale.position.as_ref());

    // From there the feed misses nothing.
    let moved = Settings {
        position: Some(end_lsn.clone()),
        ..stale.clone()
    };
    admin
        .query_drop(format!("DELETE FROM {quiet} WHERE id = 1"))
        .unwrap();
    let (changes, ends) = changed(&server.changes(&moved).unwrap());
    assert_eq!(
        changes,
        [(RowOp::Delete, values(&[("id", "1")]), Values::new())]
    );
    // The last row the plane holds may be a deletion.
    admin
        .query_drop(format!("INSERT INTO {busy} VALUES (2, 5)"))
        .unwrap();
    let after = Settings {
        position: ends.last().cloned(),
        ..stale
    };
    let lines = server.changes(&after).unwrap();
    assert!(matches!(lines[0], Line::Gone { .. }), "{lines:?}");
}

#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn a_change_the_feed_cannot_carry_stops_it_after_the_ones_it_can() {
    let server = Server::from_env();
    for (stopper, reason) in [
        ("ALTER TABLE t ADD COLUMN x INT", "schema_changed"),
        ("TRUNCATE TABLE t", "schema_changed"),
        ("DROP TABLE t", "table_missing"),
        ("RENAME TABLE t TO t_old", "table_missing"),
        (
            "SET SESSION binlog_format = STATEMENT; UPDATE t SET n = 2",
            "binlog_format_not_row",
        ),
        (
            "SET SESSION binlog_row_image = MINIMAL; UPDATE t SET n = 2 WHERE id = 1",
            "binlog_row_image_not_full",
        ),
        (
            "SET SESSION binlog_row_value_options = PARTIAL_JSON; \
             UPDATE t SET j = JSON_SET(j, '$.a', 2) WHERE id = 1",
            "binlog_row_value_options_not_empty",
        ),
        (
            "XA START 'x'; UPDATE t SET n = 2; XA END 'x'; XA PREPARE 'x'; XA COMMIT 'x'",
            "xa_unsupported",
        ),
    ] {
        let table = unique("stop");
        let mut admin = server.admin();
        admin
            .query_drop(format!(
                "CREATE TABLE {table} (id INT PRIMARY KEY, n INT, j JSON)"
            ))
            .unwrap();
        let feed = server.feed(&table);
        admin
            .query_drop(format!(
                r#"INSERT INTO {table} VALUES (1, 1, '{{"a": 1, "b": "{}"}}')"#,
                "x".repeat(200)
            ))
            .unwrap();
        for sql in stopper.split("; ") {
            let sql = sql
                .replace("TABLE t", &format!("TABLE {table}"))
                .replace("UPDATE t", &format!("UPDATE {table}"))
                .replace("TO t", &format!("TO {table}"))
                .replace("'x'", &format!("'{table}'"));
            admin
                .query_drop(&sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        if reason == "table_missing" {
            assert_eq!(server.changes(&feed), Err(Refusal(reason)), "{stopper}");
            continue;
        }
        let (changes, ends) = changed(&server.changes(&feed).unwrap());
        assert_eq!((changes.len(), ends.len()), (1, 1), "{stopper}");
        let next = Settings {
            position: ends.last().cloned(),
            ..feed
        };
        assert_eq!(server.changes(&next), Err(Refusal(reason)), "{stopper}");
    }
}

/// An index changes no row, so it must not stop the feed.
#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn statements_that_leave_the_rows_alone_do_not_stop_the_feed() {
    let server = Server::from_env();
    let (table, copy) = (unique("alone"), unique("copy"));
    let mut admin = server.admin();
    let tagged = admin.server_version() >= (8, 3, 0);
    admin
        .query_drop(format!("CREATE TABLE {table} (id INT PRIMARY KEY, n INT)"))
        .unwrap();
    let feed = server.feed(&table);
    for sql in [
        format!("CREATE INDEX by_n ON {table} (n)"),
        format!("ANALYZE TABLE {table}"),
        format!("CREATE VIEW {table}_v AS SELECT * FROM {table}"),
        format!("CREATE TRIGGER {table}_t BEFORE INSERT ON {table} FOR EACH ROW SET NEW.n = 4"),
        format!("INSERT INTO {table} VALUES (1, 1)"),
        format!("CREATE TABLE {copy} AS SELECT * FROM {table}"),
        // As a managed server's heartbeat does.
        format!("CREATE TABLE mysql.{copy} (id INT PRIMARY KEY)"),
        "SET SESSION binlog_format = STATEMENT".into(),
        format!("INSERT INTO mysql.{copy} VALUES (1)"),
        "SET SESSION binlog_format = ROW".into(),
        "SAVEPOINT s".into(),
        "BEGIN".into(),
        format!("INSERT INTO {copy} VALUES (3, 3)"),
        "SAVEPOINT s".into(),
        format!("INSERT INTO {table} VALUES (2, 2)"),
        "ROLLBACK TO s".into(),
        format!("INSERT INTO {table} VALUES (3, 3)"),
        "COMMIT".into(),
        // MySQL 8.0 has no tagged transactions.
        if tagged {
            "SET SESSION gtid_next = 'AUTOMATIC:sekai_tag'".into()
        } else {
            "DO 0".into()
        },
        format!("UPDATE {table} SET n = 5 WHERE id = 1"),
    ] {
        admin
            .query_drop(&sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    let lines = server.changes(&feed).unwrap();
    let (changes, ends) = changed(&lines);
    let ids: Vec<_> = changes
        .iter()
        .map(|(_, key, row)| (key["id"].as_deref().unwrap(), row["n"].as_deref().unwrap()))
        .collect();
    assert_eq!(ids, [("1", "4"), ("3", "4"), ("1", "5")]);
    // A position with a tagged transaction reads on from it.
    assert_eq!(ends.last().unwrap().contains(":sekai_tag:1"), tagged);
    admin
        .query_drop(format!("DELETE FROM {table} WHERE id = 1"))
        .unwrap();
    let next = Settings {
        position: ends.last().cloned(),
        ..feed
    };
    let (changes, _) = changed(&server.changes(&next).unwrap());
    assert_eq!(changes.len(), 1);
}

#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn check_names_what_the_database_lacks() {
    let server = Server::from_env();
    let mut admin = server.admin();
    let password = server.opts.get_pass().unwrap();
    let parent = unique("parent");
    for (definition, expected) in [
        ("(id INT PRIMARY KEY)", Ok(())),
        ("(id INT)", Err("primary_key_missing")),
        (
            "(id INT PRIMARY KEY, c CHAR(1) CHARACTER SET latin1)",
            Err("column_charset_unsupported"),
        ),
        ("(id FLOAT PRIMARY KEY)", Err("key_type_unsupported")),
        (
            "(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES PARENT (id) ON DELETE CASCADE)",
            Err("foreign_key_cascade_unsupported"),
        ),
        (
            "(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES PARENT (id))",
            Ok(()),
        ),
    ] {
        let table = unique("check");
        admin
            .query_drop(format!(
                "CREATE TABLE IF NOT EXISTS {parent} (id INT PRIMARY KEY)"
            ))
            .unwrap();
        admin
            .query_drop(format!(
                "CREATE TABLE {table} {}",
                definition.replace("PARENT", &parent)
            ))
            .unwrap();
        assert_eq!(
            server.check(&server.settings(&table), password),
            expected.map_err(Refusal),
            "{definition}"
        );
    }
    let settings = server.settings(&parent);
    let refused =
        |settings: &Settings, password: &str| server.check(settings, password).unwrap_err().0;
    assert_eq!(refused(&settings, &password[1..]), "auth_failed");
    let changed = |change: fn(&mut Settings)| {
        let mut settings = settings.clone();
        change(&mut settings);
        settings
    };
    let view = unique("view");
    admin
        .query_drop(format!("CREATE VIEW {view} AS SELECT * FROM {parent}"))
        .unwrap();
    for (settings, reason) in [
        (server.settings("missing"), "table_missing"),
        (server.settings(&view), "not_a_table"),
        (
            changed(|s| s.database = "missing".into()),
            "database_missing",
        ),
        (changed(|s| s.ca_pem = None), "tls_handshake_failed"),
        (
            changed(|s| s.server_name = "other.example".into()),
            "tls_handshake_failed",
        ),
    ] {
        assert_eq!(refused(&settings, password), reason);
    }

    // Each permission a capture account needs, by what it is refused for.
    let user = unique("u").chars().take(32).collect::<String>();
    let created: mysql::Row = admin
        .query_first(format!(
            "CREATE USER '{user}' IDENTIFIED WITH caching_sha2_password BY RANDOM PASSWORD"
        ))
        .unwrap()
        .unwrap();
    let secret: String = created.get("generated password").unwrap();
    let as_user = Settings {
        user: user.clone(),
        ..settings.clone()
    };
    let database = &settings.database;
    for (grant, before) in [
        (
            format!("SELECT ON {database}.{parent}"),
            "permission_missing",
        ),
        (
            "REPLICATION CLIENT ON *.*".into(),
            "replication_permission_missing",
        ),
        (
            "REPLICATION SLAVE ON *.*".into(),
            "replication_permission_missing",
        ),
    ] {
        assert_eq!(refused(&as_user, &secret), before, "before {grant}");
        admin
            .query_drop(format!("GRANT {grant} TO '{user}'"))
            .unwrap();
    }
    assert_eq!(server.check(&as_user, &secret), Ok(()));
}

#[test]
#[ignore = "needs a MySQL server; run scripts/mysql-conformance.sh"]
fn a_position_the_log_no_longer_or_never_held_is_refused() {
    let server = Server::from_env();
    let table = unique("reach");
    let mut admin = server.admin();
    admin
        .query_drop(format!("CREATE TABLE {table} (id INT PRIMARY KEY)"))
        .unwrap();
    // Only the server's own setup is in the first file.
    let files: Vec<(String, u64, String)> = admin.query("SHOW BINARY LOGS").unwrap();
    // A server that ran this test before has purged it already.
    if let Some((second, ..)) = files.get(1) {
        admin
            .query_drop(format!("PURGE BINARY LOGS TO '{second}'"))
            .unwrap();
    }
    let id: String = admin.query_first("SELECT @@server_uuid").unwrap().unwrap();
    let at = |position: String| Settings {
        position: Some(position),
        key: Some(vec!["1".into()]),
        ..server.settings(&table)
    };
    for (position, reason) in [
        (format!("{id}:1"), "retention_lost"),
        (format!("{id}:1-999999999"), "position_unknown"),
        (
            "3e11fa47-71ca-11e1-9e33-c80aa9429562:1".into(),
            "position_unknown",
        ),
        ("x".into(), "invalid_config"),
        (String::new(), "invalid_config"),
    ] {
        let settings = at(position);
        assert_eq!(server.changes(&settings), Err(Refusal(reason)));
    }
    assert_eq!(
        server.snapshot(&at(format!("{id}:1"))),
        Err(Refusal("retention_lost"))
    );
}
