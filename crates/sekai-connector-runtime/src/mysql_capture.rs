//! The `mysql_capture` connector type (ADR 0170): `check`, snapshot pages
//! and ordered change pages of one table, read from a MySQL server's
//! row-based binary log by the sandboxed change-capture child.
//!
//! Records, supervision and failures are those of
//! [`postgres_capture`](crate::postgres_capture). What differs is the
//! position: `P` is the set of transactions (GTIDs) the plane holds, and
//! the server keeps no state for the reader. So nothing is created on the
//! server, and any server of the same replication group can continue.
//!
//! The snapshot's cursor is `my1s/<P>/<last key>`, and its last page hands
//! off as `my1/<P>/<last key>`. The feed's cursor is `my1/<P>/<key>`, or
//! `my1/<P>/<key>/<gtid>/<index>` when the plane also holds the changes
//! before `index` of the transaction `gtid`. `key` is the last record's
//! `external_id`, which only serves a quiet table: the server purges its
//! log by age, whether or not the table changed. So once transactions the
//! plane lacks are [`STALE_AFTER_SECS`] old and none changed the table,
//! the child reads that key's row again, and its upsert (or tombstone)
//! moves the position.

use std::fmt;
use std::sync::Mutex;

use sekai_source_sdk::{
    ChangeFeedPage, Connector, ConnectorFailure, GenerationSnapshotPage, MAX_SOURCE_CURSOR_BYTES,
    PlaneView,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::capture_pages::Capture;
use crate::capture_pages::{
    self, Cursor, Kind, Line, Next, Outcome, Position, Reading, Runner, Snapshot, SnapshotCursor,
    SnapshotReading, key_values, next_line, report_refusal,
};
use crate::rest::now_ms;
use crate::sync::Prepared;

/// The MySQL port an endpoint without one connects to.
const DEFAULT_PORT: u16 = 3306;

/// This family's part of the child's start message.
const FAMILY: &str = "mysql";

/// How old an unread transaction may get before a quiet table's position
/// moves past it: far below any sensible log retention, and rare enough
/// that the extra upsert does not matter.
const STALE_AFTER_SECS: u32 = 3600;

/// A set of transactions, or one, in the child's canonical text.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
struct Gtids(String);

impl TryFrom<String> for Gtids {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        // Nothing that could end a cursor's part.
        let plain = |byte: u8| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_:,-".contains(&byte)
        };
        if text.is_empty() || !text.bytes().all(plain) {
            return Err("not a set of transactions");
        }
        Ok(Self(text))
    }
}

impl fmt::Display for Gtids {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Position for Gtids {
    const SNAPSHOT_PREFIX: &str = "my1s/";

    fn parse(text: &str) -> Option<Self> {
        Self::try_from(text.to_owned()).ok()
    }

    /// A set can be longer than a version may be.
    fn version(&self) -> String {
        format!("sha256:{:x}", Sha256::digest(&self.0))
    }
}

/// The feed cursor; see the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FeedCursor {
    at: Cursor<Gtids>,
    key: String,
}

impl FeedCursor {
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.strip_prefix("my1/")?.split('/');
        let lsn = Gtids::parse(parts.next()?)?;
        let key = parts.next()?.to_owned();
        key_values(&key)?;
        let within = match (parts.next(), parts.next(), parts.next()) {
            (None, _, _) => None,
            (Some(gtid), Some(index), None) => Some((Gtids::parse(gtid)?, index.parse().ok()?)),
            _ => return None,
        };
        Some(Self {
            at: Cursor { lsn, within },
            key,
        })
    }

    /// The cursor's text, refused when the plane could not store it.
    fn store(&self) -> Result<String, ConnectorFailure> {
        stored(self.to_string())
    }
}

/// A server whose set has too many gaps makes a cursor too long.
fn stored(cursor: String) -> Result<String, ConnectorFailure> {
    if cursor.len() > MAX_SOURCE_CURSOR_BYTES {
        report_refusal(FAMILY, "position_too_long");
        return Err(ConnectorFailure::Invalid);
    }
    Ok(cursor)
}

impl fmt::Display for FeedCursor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "my1/{}/{}", self.at.lsn, self.key)?;
        if let Some((gtid, index)) = &self.at.within {
            write!(formatter, "/{gtid}/{index}")?;
        }
        Ok(())
    }
}

/// Opens the type for a prepared Source; register it with
/// `Connectors::with(&MYSQL_CAPTURE_CONNECTOR, move |prepared| mysql_capture::open(prepared, &capture))`.
pub fn open(
    prepared: &Prepared,
    capture: &Capture,
) -> Result<Box<dyn Connector + Send>, ConnectorFailure> {
    let text = |name| capture_pages::text(prepared, name);
    let runner = Runner::new(prepared, capture, DEFAULT_PORT)?;
    Ok(Box::new(MysqlCapture {
        settings: Settings {
            server_name: runner.endpoint.host.clone(),
            user: text("user")?,
            database: text("database")?,
            table: text("table")?,
            ca_pem: capture.ca_pem.clone(),
            position: None,
            key: None,
            max_commits: 0,
            max_rows: 0,
            stale_after_secs: STALE_AFTER_SECS,
        },
        runner,
        record_kind: text("record_kind")?,
    }))
}

struct MysqlCapture {
    runner: Runner,
    settings: Settings,
    record_kind: String,
}

/// The MySQL part of the child's start message.
#[derive(Debug, Clone, Serialize)]
struct Settings {
    server_name: String,
    user: String,
    database: String,
    table: String,
    ca_pem: Option<String>,
    position: Option<String>,
    key: Option<Vec<String>>,
    max_commits: u32,
    max_rows: u32,
    stale_after_secs: u32,
}

impl Connector for MysqlCapture {
    fn check(&mut self) -> Result<(), ConnectorFailure> {
        self.runner
            .supervised("check", FAMILY, &self.settings, |out| {
                match next_line::<Gtids>(out) {
                    Next::Line(Line::Checked) => Outcome::Done(()),
                    Next::Line(other) => other.outcome(),
                    Next::End => Outcome::Ended(None),
                    Next::Invalid => Outcome::Invalid,
                }
            })
    }

    fn read_snapshot_page(
        &mut self,
        committed_cursor: Option<&str>,
        max_records: usize,
    ) -> Result<GenerationSnapshotPage, ConnectorFailure> {
        // Any other cursor, such as a feed position the plane moved to
        // recovery, starts a new snapshot.
        let from = match committed_cursor {
            Some(text) if text.starts_with(Gtids::SNAPSHOT_PREFIX) => {
                Some(SnapshotCursor::<Gtids>::parse(text).ok_or(ConnectorFailure::Invalid)?)
            }
            _ => None,
        };
        if max_records == 0 {
            return Err(ConnectorFailure::Invalid);
        }
        let settings = Settings {
            position: from.as_ref().map(|from| from.lsn.to_string()),
            key: from.as_ref().map(|from| from.after.clone()),
            max_rows: u32::try_from(max_records).unwrap_or(u32::MAX),
            ..self.settings.clone()
        };
        let reading = SnapshotReading {
            from: from.as_ref(),
            max_records,
            kind: Kind {
                record_kind: &self.record_kind,
                now_ms: now_ms(),
            },
            retained: Mutex::default(),
        };
        let read = self
            .runner
            .supervised("snapshot", FAMILY, &settings, |out| reading.read(out))?;
        // This family has no slot to be missing.
        let Snapshot::Page(page) = read else {
            return Err(ConnectorFailure::Invalid);
        };
        let key = page
            .records
            .last()
            .map(|last| last.external_id.clone())
            .ok_or(ConnectorFailure::Invalid)?;
        let source_feed_epoch = page
            .complete
            .then(|| format!("{FAMILY}@{}", page.lsn.version()));
        let proposed_next_cursor = if page.complete {
            FeedCursor {
                at: Cursor {
                    lsn: page.lsn,
                    within: None,
                },
                key,
            }
            .store()?
        } else {
            stored(SnapshotCursor::text(&page.lsn, &key))?
        };
        Ok(GenerationSnapshotPage {
            records: page.records,
            proposed_next_cursor,
            collected_at_ms: reading.kind.now_ms,
            complete: page.complete,
            source_feed_epoch,
            handoff_offset: page.complete.then_some(0),
        })
    }

    fn read_changes_with_plane(
        &mut self,
        committed_cursor: &str,
        _source_feed_epoch: &str,
        committed_offset: u64,
        max_records: usize,
        _plane: &mut dyn PlaneView,
    ) -> Result<ChangeFeedPage, ConnectorFailure> {
        let FeedCursor { at, key } =
            FeedCursor::parse(committed_cursor).ok_or(ConnectorFailure::Invalid)?;
        if max_records == 0 {
            return Err(ConnectorFailure::Invalid);
        }
        // Inside a transaction, the next page has a change of its own.
        let quiet = at.within.is_none();
        let settings = Settings {
            position: Some(at.lsn.to_string()),
            key: if quiet { key_values(&key) } else { None },
            // Every transaction the child writes carries a change.
            max_commits: u32::try_from(max_records).unwrap_or(u32::MAX),
            ..self.settings.clone()
        };
        let reading = Reading {
            from: at,
            offset: committed_offset,
            max_records,
            kind: Kind {
                record_kind: &self.record_kind,
                now_ms: now_ms(),
            },
            retained: Mutex::default(),
            refresh: quiet.then_some(key.as_str()),
        };
        let page = self
            .runner
            .supervised("changes", FAMILY, &settings, |out| reading.read(out))?;
        // A page without records commits nothing, so its cursor is the
        // plane's own.
        let proposed_next_cursor = match page.records.last() {
            None => committed_cursor.to_owned(),
            Some(last) => FeedCursor {
                at: page.next,
                key: last.external_id.clone(),
            }
            .store()?,
        };
        Ok(ChangeFeedPage {
            offset_start: committed_offset,
            records: page.records,
            proposed_next_cursor,
            collected_at_ms: reading.kind.now_ms,
            caught_up: page.caught_up,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_pages::Page;

    const P: &str = "3e11fa47-71ca-11e1-9e33-c80aa9429562:1-5";
    const ID: &str = "3e11fa47-71ca-11e1-9e33-c80aa9429562";

    #[test]
    fn cursors_carry_the_set_the_last_key_and_a_part_of_the_next() {
        for text in [
            format!("my1/{P}/eu~a%2Fb"),
            format!("my1/{P},{ID}:tag:1/7/{ID}:6/2"),
        ] {
            assert_eq!(FeedCursor::parse(&text).unwrap().to_string(), text);
        }
        for text in [
            format!("my1/{P}"),
            format!("my1/{P}/"),
            format!("my1/{P}/%61"),
            format!("my1/{P}/7/{ID}:6"),
            format!("my1/{P}/7/{ID}:6/2/3"),
            format!("my1/{P}/7/{ID}:6/-2"),
            "my1//7".into(),
            "my1/X Y/7".into(),
            format!("pg1/{P}/7"),
        ] {
            assert_eq!(FeedCursor::parse(&text), None, "{text:?}");
        }
        let cursor = SnapshotCursor::<Gtids>::parse(&format!("my1s/{P}/7")).unwrap();
        assert_eq!((cursor.lsn.0.as_str(), cursor.key.as_str()), (P, "7"));
        assert_eq!(stored("x".repeat(4096)).map(|text| text.len()), Ok(4096));
        assert_eq!(stored("x".repeat(4097)), Err(ConnectorFailure::Invalid));
    }

    fn read(refresh: Option<&str>, lines: &[String]) -> Outcome<Page<Gtids>> {
        let reading = Reading {
            from: Cursor {
                lsn: Gtids(P.into()),
                within: None,
            },
            offset: 4,
            max_records: 10,
            kind: Kind {
                record_kind: "Item",
                now_ms: 1,
            },
            retained: Mutex::default(),
            refresh,
        };
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        reading.read(&mut text.as_bytes())
    }

    /// The row of the cursor's key moves a quiet table's position, alone
    /// and with its commit; nothing else may stand in for a change.
    #[test]
    fn only_the_cursors_own_row_moves_a_quiet_tables_position() {
        let row = |id: &str| {
            serde_json::json!({ "kind": "row", "key": { "id": id }, "row": { "id": id } })
                .to_string()
        };
        let gone = r#"{"kind":"gone","key":{"id":"7"}}"#.to_owned();
        let commit = serde_json::json!({
            "kind": "commit", "commit_lsn": format!("{ID}:9"), "end_lsn": format!("{ID}:1-9"),
        })
        .to_string();
        let change = serde_json::json!({
            "kind": "change", "commit_lsn": format!("{ID}:9"), "index": 0,
            "relation": "shop.items", "op": "insert",
            "key": { "id": "8" }, "row": { "id": "8" }, "unchanged": [],
        })
        .to_string();
        let end = r#"{"kind":"caught_up","wal_end":""}"#.to_owned();
        for (line, deleted) in [(row("7"), false), (gone.clone(), true)] {
            let lines = [line, commit.clone(), end.clone()];
            let Outcome::Done(page) = read(Some("7"), &lines) else {
                panic!();
            };
            let [record] = page.records.as_slice() else {
                panic!("{:?}", page.records);
            };
            assert_eq!(
                (record.source_version.as_str(), record.source_sequence),
                (format!("{ID}:9.0").as_str(), Some(5))
            );
            assert_eq!(record.deleted, deleted);
            assert_eq!(page.next.lsn.0, format!("{ID}:1-9"));
            assert!(page.caught_up);
        }
        for (refresh, lines) in [
            (Some("7"), vec![row("8"), commit.clone()]),
            (None, vec![row("7"), commit.clone()]),
            (Some("7"), vec![row("7"), end.clone()]),
            (Some("7"), vec![row("7"), gone.clone(), commit.clone()]),
            (Some("7"), vec![row("7"), change.clone(), commit.clone()]),
            (Some("7"), vec![change, row("7"), commit.clone()]),
        ] {
            assert_eq!(read(refresh, &lines), Outcome::Invalid, "{lines:?}");
        }
        // Cut short before its commit, the row was never handed over.
        assert_eq!(read(Some("7"), &[row("7")]), Outcome::Ended(None));
    }
}
