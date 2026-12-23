//! What every change-capture family of this runtime shares: starting and
//! supervising the sandboxed child, reading its lines into pages, and the
//! records a change makes. A family supplies its settings, its cursors and
//! its [`Position`]; `postgres_capture` documents the behavior.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, Read};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use sekai_source_sdk::{
    ConfigValue, ConnectorFailure, Destination, EgressAllowlist, PropertyValue, SourceRecord,
    column_name_suggests_sensitive,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::capture::{self, CaptureChild, ConnectRefused, EXIT_UNAVAILABLE, Unavailable};
use crate::child::{ChildError, Streamed};
use crate::credentials::Secret;
use crate::relational::{digest_of, percent_decode, percent_encode};
use crate::sync::Prepared;

/// A place in a family's change log, as its child writes it.
pub(crate) trait Position:
    Clone + PartialEq + fmt::Debug + fmt::Display + DeserializeOwned + Send + Sync
{
    /// What a snapshot cursor starts with.
    const SNAPSHOT_PREFIX: &str;

    /// The position in a cursor, or `None` for one that cannot be.
    fn parse(text: &str) -> Option<Self>;

    /// The version of the rows a snapshot reads after this position.
    fn version(&self) -> String;
}

/// How long one child run may take. The child stops a page once the
/// stream idles, well inside this.
const RUN_TIMEOUT: Duration = Duration::from_secs(30);

/// The waits before each restart of a child that died.
pub(crate) const RESTARTS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

/// The longest line the child writes, newline included.
const MAX_LINE_BYTES: u64 = 64 * 1024 * 1024;

/// Paths the child reads under its sandbox besides its own executable:
/// the usual system trust roots.
const TRUST_ROOTS: [&str; 3] = ["/etc/ssl", "/usr/lib/ssl", "/etc/pki"];

/// What every capture Source of this runtime shares: the installed child
/// and the operator's CA (PEM), trusted beside the system roots.
#[derive(Debug, Clone)]
pub struct Capture {
    child: CaptureChild,
    pub(crate) ca_pem: Option<String>,
}

impl Capture {
    pub fn new(child: CaptureChild, ca_pem: Option<String>) -> Self {
        Self { child, ca_pem }
    }

    /// The capture this host offers: the child installed beside the
    /// runtime, once its sandbox self-test passes with the paths every run
    /// reads. Linux only; elsewhere, or when the test fails, the reason.
    pub fn offered(ca_pem: Option<String>) -> Result<Self, Unavailable> {
        let child = CaptureChild::beside_runtime()
            .ok_or_else(|| Unavailable("change-capture child not installed".into()))?;
        child.self_test(&read_paths(child.path()))?;
        Ok(Self::new(child, ca_pem))
    }
}

/// The paths the child reads under its sandbox: its own executable and
/// the system trust roots this host has. A path the sandbox cannot open
/// would make it fail closed, so only existing ones are listed.
fn read_paths(child: &Path) -> Vec<&Path> {
    std::iter::once(child)
        .chain(
            TRUST_ROOTS
                .iter()
                .map(Path::new)
                .filter(|path| path.exists()),
        )
        .collect()
}

/// One Source's child: where it connects, and with which password.
pub(crate) struct Runner {
    pub(crate) child: CaptureChild,
    pub(crate) endpoint: Destination,
    pub(crate) egress: EgressAllowlist,
    pub(crate) password: Secret,
}

/// A required text field of the Source's configuration.
pub(crate) fn text(prepared: &Prepared, name: &str) -> Result<String, ConnectorFailure> {
    match prepared.config.get(name) {
        Some(ConfigValue::Text(value)) if !value.is_empty() => Ok(value.clone()),
        _ => Err(ConnectorFailure::Invalid),
    }
}

impl Runner {
    pub(crate) fn new(
        prepared: &Prepared,
        capture: &Capture,
        default_port: u16,
    ) -> Result<Self, ConnectorFailure> {
        let mut endpoint =
            Destination::parse(&text(prepared, "endpoint")?).ok_or(ConnectorFailure::Invalid)?;
        endpoint.port = Some(endpoint.port.unwrap_or(default_port));
        Ok(Self {
            child: capture.child.clone(),
            endpoint,
            egress: prepared.egress.clone(),
            password: prepared
                .credentials
                .get("password")
                .ok_or(ConnectorFailure::AuthFailed)?
                .clone(),
        })
    }

    /// Runs the child in `mode`, with `family`'s settings, until `read` concludes, restarting a child
    /// that died with [`RESTARTS`] backoff.
    pub(crate) fn supervised<T: Send>(
        &self,
        mode: &str,
        family: &str,
        settings: &impl Serialize,
        read: impl Fn(&mut dyn BufRead) -> Outcome<T> + Sync,
    ) -> Result<T, ConnectorFailure> {
        let start = serde_json::json!({
            "credential": self.password.expose(),
            "read_paths": self.read_paths(),
            family: settings,
        })
        .to_string()
        .into_bytes();
        let mut waits = RESTARTS.iter();
        loop {
            match self.attempt(mode, family, &start, &read) {
                Attempt::Done(value) => return Ok(value),
                Attempt::Failed(failure) => return Err(failure),
                Attempt::Died(failure) => match waits.next() {
                    Some(wait) => std::thread::sleep(*wait),
                    None => return Err(failure),
                },
            }
        }
    }

    fn attempt<T: Send>(
        &self,
        mode: &str,
        family: &str,
        start: &[u8],
        read: &(impl Fn(&mut dyn BufRead) -> Outcome<T> + Sync),
    ) -> Attempt<T> {
        let socket = match capture::connect_admitted(&self.endpoint, &self.egress) {
            Ok(socket) => socket,
            Err(ConnectRefused::Egress) => return Attempt::Failed(ConnectorFailure::Invalid),
            Err(ConnectRefused::Unreachable) => {
                return Attempt::Died(ConnectorFailure::Unreachable);
            }
        };
        match self.child.stream(mode, &socket, start, RUN_TIMEOUT, read) {
            Ok(Streamed { status, read }) => {
                if let Outcome::Refused(reason) = &read {
                    report_refusal(family, reason);
                }
                let code = status.and_then(|status| status.code());
                read.settle(code)
            }
            Err(ChildError::Spawn) => Attempt::Failed(ConnectorFailure::Unavailable),
            Err(ChildError::Overran) => Attempt::Died(ConnectorFailure::Unavailable),
        }
    }

    fn read_paths(&self) -> Vec<&Path> {
        read_paths(self.child.path())
    }
}

/// The log the slot retains, as the child last measured it.
pub(crate) type Retained = Mutex<Option<(i64, String)>>;

/// Tells the operator by name what a database lacks, such as the setting
/// to change: the Source's health only says that it is refused.
pub(crate) fn report_refusal(family: &str, reason: &str) {
    let named = reason.len() <= 64
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    let reason = if named { reason } else { "unnamed" };
    eprintln!("sekai-connector-runtime: {family} capture refused: {reason}");
}

/// One child run's result.
pub(crate) enum Attempt<T> {
    Done(T),
    /// Final: restarting would not help.
    Failed(ConnectorFailure),
    /// The child died or was turned away for now; restart it, or fail
    /// with this once the restarts are spent.
    Died(ConnectorFailure),
}

/// A row whose key is missing, null or empty has no `external_id`.
pub(crate) const KEY_UNUSABLE: &str = "key_unusable";

/// What a reader made of the child's output.
#[derive(Debug, PartialEq)]
pub(crate) enum Outcome<T> {
    /// The reader has what it needs, whatever the child does next.
    Done(T),
    Refused(String),
    /// The host cannot apply the child's sandbox.
    Unavailable,
    /// The output ended. `Some` is complete if the child exited cleanly.
    Ended(Option<T>),
    Invalid,
}

impl<T> Outcome<T> {
    /// The run's result, given the child's exit code (`None` when it was
    /// stopped or killed by a signal).
    pub(crate) fn settle(self, code: Option<i32>) -> Attempt<T> {
        match self {
            Self::Done(value) => Attempt::Done(value),
            Self::Ended(Some(value)) if code == Some(0) => Attempt::Done(value),
            Self::Unavailable => Attempt::Failed(ConnectorFailure::Unavailable),
            Self::Ended(_) if code == Some(EXIT_UNAVAILABLE) => {
                Attempt::Failed(ConnectorFailure::Unavailable)
            }
            Self::Ended(_) => Attempt::Died(ConnectorFailure::Unavailable),
            Self::Refused(reason) => refused(&reason),
            Self::Invalid => Attempt::Failed(ConnectorFailure::Invalid),
        }
    }
}

/// A refusal the child named, as the Source's health records it.
pub(crate) fn refused<T>(reason: &str) -> Attempt<T> {
    match reason {
        "auth_failed" | "auth_method_unsupported" => Attempt::Failed(ConnectorFailure::AuthFailed),
        "permission_missing" | "replication_permission_missing" => {
            Attempt::Failed(ConnectorFailure::PermissionMissing)
        }
        "connection_closed" => Attempt::Died(ConnectorFailure::Unreachable),
        // The previous child's session still holds the slot, or another
        // runtime created it a moment ago.
        "slot_in_use" | "slot_conflict" => Attempt::Died(ConnectorFailure::Unavailable),
        // Fails visibly; the next sync tries again once a row exists.
        "table_empty" => Attempt::Failed(ConnectorFailure::Unavailable),
        _ => Attempt::Failed(ConnectorFailure::Invalid),
    }
}

/// One line the child writes, as far as the runtime reads it.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Line<P> {
    Change {
        commit_lsn: P,
        index: u32,
        relation: String,
        op: Op,
        key: BTreeMap<String, Option<String>>,
        row: BTreeMap<String, Option<String>>,
        unchanged: Vec<String>,
    },
    Truncate {},
    Commit {
        commit_lsn: P,
        end_lsn: P,
    },
    SlotCreated {},
    SlotMissing {},
    RetainedLog {
        bytes: i64,
        wal_status: String,
    },
    SnapshotAt {
        lsn: P,
    },
    Row {
        key: BTreeMap<String, Option<String>>,
        row: BTreeMap<String, Option<String>>,
    },
    Gone {
        key: BTreeMap<String, Option<String>>,
    },
    SnapshotEnd {
        complete: bool,
    },
    CaughtUp {},
    Checked,
    Refused {
        reason: String,
    },
    Unavailable {},
}

impl<P> Line<P> {
    /// The outcome of a line that ends a reader that did not expect it.
    pub(crate) fn outcome<T>(self) -> Outcome<T> {
        match self {
            Self::Refused { reason } => Outcome::Refused(reason),
            Self::Unavailable {} => Outcome::Unavailable,
            _ => Outcome::Invalid,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Op {
    Insert,
    Update,
    Delete,
}

pub(crate) enum Next<P> {
    Line(Line<P>),
    End,
    Invalid,
}

/// The next whole line. A line cut short by the end of the output is the
/// end: the child died writing it.
pub(crate) fn next_line<P: Position>(out: &mut dyn BufRead) -> Next<P> {
    let mut line = Vec::new();
    match (&mut *out)
        .take(MAX_LINE_BYTES)
        .read_until(b'\n', &mut line)
    {
        Ok(0) => Next::End,
        Ok(_) if line.last() == Some(&b'\n') => serde_json::from_slice(&line)
            .map(Next::Line)
            .unwrap_or(Next::Invalid),
        Ok(_) if line.len() as u64 == MAX_LINE_BYTES => Next::Invalid,
        Ok(_) => Next::End,
        Err(_) => Next::End,
    }
}

/// The feed position in the plane's cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cursor<P> {
    /// The end of the last transaction the plane holds whole.
    pub(crate) lsn: P,
    /// The transaction after it that the plane holds in part: its commit
    /// position and the index of its first change the plane lacks.
    pub(crate) within: Option<(P, u32)>,
}

/// One change page as read.
#[derive(Debug, PartialEq)]
pub(crate) struct Page<P> {
    pub(crate) records: Vec<SourceRecord>,
    pub(crate) next: Cursor<P>,
    pub(crate) caught_up: bool,
}

/// The snapshot position in the plane's cursor: a prefix, then
/// `<P>/<last key>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotCursor<P> {
    /// The position the snapshot reads after.
    pub(crate) lsn: P,
    /// The `external_id` of the last row the plane holds.
    pub(crate) key: String,
    /// That key's values, in column-name order.
    pub(crate) after: Vec<String>,
}

impl<P: Position> SnapshotCursor<P> {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (lsn, key) = text.strip_prefix(P::SNAPSHOT_PREFIX)?.split_once('/')?;
        Some(Self {
            lsn: P::parse(lsn)?,
            key: key.to_owned(),
            after: key_values(key)?,
        })
    }

    /// The cursor after the row whose `external_id` is `key`.
    pub(crate) fn text(lsn: &P, key: &str) -> String {
        format!("{}{lsn}/{key}", P::SNAPSHOT_PREFIX)
    }
}

/// The key values in an `external_id`, in column-name order.
pub(crate) fn key_values(external_id: &str) -> Option<Vec<String>> {
    let values = external_id
        .split('~')
        .map(|part| percent_decode(part).filter(|value| !value.is_empty()))
        .collect::<Option<Vec<_>>>()?;
    // Only the encoding this type writes, so one key has one cursor.
    let canonical: Vec<_> = values.iter().map(|value| percent_encode(value)).collect();
    (canonical.join("~") == external_id).then_some(values)
}

/// What one snapshot run read.
#[derive(Debug, PartialEq)]
pub(crate) enum Snapshot<P> {
    /// A first snapshot found no slot the plane records.
    Missing,
    Page(SnapshotPage<P>),
}

/// One snapshot page as read.
#[derive(Debug, PartialEq)]
pub(crate) struct SnapshotPage<P> {
    pub(crate) lsn: P,
    pub(crate) records: Vec<SourceRecord>,
    pub(crate) complete: bool,
}

/// What one snapshot page reads after the plane's cursor.
pub(crate) struct SnapshotReading<'a, P> {
    pub(crate) from: Option<&'a SnapshotCursor<P>>,
    pub(crate) max_records: usize,
    pub(crate) kind: Kind<'a>,
    pub(crate) retained: Retained,
}

impl<P: Position> SnapshotReading<'_, P> {
    /// Reads the child's lines into one page: the position, then rows in
    /// key order, or the starting key gone, then the page's end; or that
    /// the slot is missing and unrecorded.
    pub(crate) fn read(&self, out: &mut dyn BufRead) -> Outcome<Snapshot<P>> {
        let mut page: Option<SnapshotPage<P>> = None;
        loop {
            let line: Line<P> = match next_line(out) {
                Next::Line(line) => line,
                Next::End => return Outcome::Ended(None),
                Next::Invalid => return Outcome::Invalid,
            };
            match (line, page.as_mut()) {
                (Line::SlotCreated {}, None) => {}
                (Line::SlotMissing {}, None) if self.from.is_none() => {
                    return Outcome::Done(Snapshot::Missing);
                }
                (Line::RetainedLog { bytes, wal_status }, None) => {
                    if let Ok(mut retained) = self.retained.lock() {
                        *retained = Some((bytes, wal_status));
                    }
                }
                (Line::SnapshotAt { lsn }, None)
                    // Only a position its cursor can be read back from.
                    if P::parse(&lsn.to_string()).is_some()
                        && self.from.is_none_or(|from| from.lsn == lsn) =>
                {
                    page = Some(SnapshotPage {
                        lsn,
                        records: Vec::new(),
                        complete: false,
                    });
                }
                (Line::Row { key, row }, Some(page)) if page.records.len() < self.max_records => {
                    let version = page.lsn.version();
                    let Some(mut records) = self.kind.records(Op::Insert, &key, &row, &version)
                    else {
                        return Outcome::Refused(KEY_UNUSABLE.into());
                    };
                    page.records.append(&mut records);
                }
                // Only the key the page started after can be gone, alone.
                (Line::Gone { key }, Some(page)) if page.records.is_empty() => {
                    let id =
                        external_id(key.iter().map(|(column, value)| (column, value.as_deref())));
                    match (id, self.from) {
                        (Some(id), Some(from)) if id == from.key => {
                            let version = page.lsn.version();
                            page.records.push(self.kind.record(
                                id,
                                &version,
                                BTreeMap::new(),
                                true,
                            ));
                        }
                        _ => return Outcome::Invalid,
                    }
                }
                (Line::SnapshotEnd { complete }, Some(page)) if !page.records.is_empty() => {
                    page.complete = complete;
                    break;
                }
                (other, _) => return other.outcome(),
            }
        }
        page.map_or(Outcome::Invalid, |page| Outcome::Done(Snapshot::Page(page)))
    }
}

/// How one change becomes records of the Source's kind.
pub(crate) struct Kind<'a> {
    pub(crate) record_kind: &'a str,
    pub(crate) now_ms: i64,
}

/// What one change page reads after the plane's state.
pub(crate) struct Reading<'a, P> {
    pub(crate) from: Cursor<P>,
    pub(crate) offset: u64,
    pub(crate) max_records: usize,
    pub(crate) kind: Kind<'a>,
    pub(crate) retained: Retained,
    /// The `external_id` whose current row may stand in for a change on a
    /// page without one, to move the position of a quiet table.
    pub(crate) refresh: Option<&'a str>,
}

impl<P: Position> Reading<'_, P> {
    /// Reads the child's lines into one page: whole transactions while
    /// they fit, then the changes of the next one that fit. A record that
    /// changes again also ends the page, and starts the next one.
    pub(crate) fn read(&self, out: &mut dyn BufRead) -> Outcome<Page<P>> {
        let mut page = Page {
            records: Vec::new(),
            next: Cursor {
                lsn: self.from.lsn.clone(),
                within: None,
            },
            caught_up: false,
        };
        // The one table's name, from its first change.
        let mut table: Option<String> = None;
        // Whether the first transaction read has been checked against the
        // one the cursor holds in part.
        let mut first = true;
        let mut held = None;
        loop {
            let line = match next_line(out) {
                Next::Line(line) => line,
                // The child stops on its own after `max_commits`.
                Next::End => return Outcome::Ended(held.is_none().then_some(page)),
                Next::Invalid => return Outcome::Invalid,
            };
            // Only its commit follows a row that stands in for a change.
            if held.is_some() && !matches!(line, Line::Commit { .. }) {
                return Outcome::Invalid;
            }
            match line {
                Line::Change {
                    commit_lsn,
                    index,
                    relation,
                    op,
                    key,
                    row,
                    unchanged,
                } => {
                    if first {
                        first = false;
                        if self
                            .from
                            .within
                            .as_ref()
                            .is_some_and(|(commit, _)| *commit != commit_lsn)
                        {
                            return Outcome::Invalid;
                        }
                    }
                    if self
                        .from
                        .within
                        .as_ref()
                        .is_some_and(|(commit, next)| *commit == commit_lsn && index < *next)
                    {
                        continue;
                    }
                    if table.get_or_insert_with(|| relation.clone()) != &relation
                        || !unchanged.is_empty()
                    {
                        return Outcome::Invalid;
                    }
                    let version = format!("{commit_lsn}.{index}");
                    let Some(records) = self.kind.records(op, &key, &row, &version) else {
                        return Outcome::Refused(KEY_UNUSABLE.into());
                    };
                    // The plane refuses a batch that names a record twice.
                    let again = page.records.iter().any(|held| {
                        records
                            .iter()
                            .any(|new| new.external_id == held.external_id)
                    });
                    if again || page.records.len() + records.len() > self.max_records {
                        if page.records.is_empty() {
                            return Outcome::Invalid;
                        }
                        page.next.within = Some((commit_lsn, index));
                        return Outcome::Done(page);
                    }
                    for mut record in records {
                        record.source_sequence = Some(self.offset + page.records.len() as u64 + 1);
                        page.records.push(record);
                    }
                }
                Line::Row { key, row } if self.refreshes(&page, &held, &key) => {
                    held = Some((Op::Insert, key, row));
                }
                Line::Gone { key } if self.refreshes(&page, &held, &key) => {
                    held = Some((Op::Delete, key, BTreeMap::new()));
                }
                Line::Commit {
                    commit_lsn,
                    end_lsn,
                } => {
                    first = false;
                    if let Some((op, key, row)) = held.take() {
                        // No change of that transaction has this version:
                        // it did not touch the table.
                        let version = format!("{commit_lsn}.0");
                        let Some(records) = self.kind.records(op, &key, &row, &version) else {
                            return Outcome::Refused(KEY_UNUSABLE.into());
                        };
                        for mut record in records {
                            record.source_sequence =
                                Some(self.offset + page.records.len() as u64 + 1);
                            page.records.push(record);
                        }
                    }
                    page.next = Cursor {
                        lsn: end_lsn,
                        within: None,
                    };
                    if page.records.len() == self.max_records {
                        return Outcome::Done(page);
                    }
                }
                // The transaction the cursor is inside must come first.
                Line::CaughtUp {} if first && self.from.within.is_some() => {
                    return Outcome::Invalid;
                }
                Line::CaughtUp {} => {
                    page.caught_up = true;
                    return Outcome::Done(page);
                }
                Line::RetainedLog { bytes, wal_status } if first => {
                    if let Ok(mut retained) = self.retained.lock() {
                        *retained = Some((bytes, wal_status));
                    }
                }
                other => return other.outcome(),
            }
        }
    }

    /// Whether `key` may stand in for a change here: the cursor's own key,
    /// alone on its page.
    fn refreshes<T>(
        &self,
        page: &Page<P>,
        held: &Option<T>,
        key: &BTreeMap<String, Option<String>>,
    ) -> bool {
        let id = external_id(key.iter().map(|(column, value)| (column, value.as_deref())));
        page.records.is_empty() && held.is_none() && id.is_some() && id.as_deref() == self.refresh
    }
}

impl Kind<'_> {
    /// The records one change makes; `None` when it cannot be one.
    fn records(
        &self,
        op: Op,
        key: &BTreeMap<String, Option<String>>,
        row: &BTreeMap<String, Option<String>>,
        version: &str,
    ) -> Option<Vec<SourceRecord>> {
        let old = external_id(key.iter().map(|(column, value)| (column, value.as_deref())))?;
        if op == Op::Delete {
            return Some(vec![self.record(old, version, BTreeMap::new(), true)]);
        }
        let new = external_id(
            key.keys()
                .map(|column| (column, row.get(column).and_then(Option::as_deref))),
        )?;
        let properties = row
            .iter()
            .filter(|(column, _)| !column_name_suggests_sensitive(column))
            .filter_map(|(column, value)| {
                Some((column.clone(), PropertyValue::String(value.clone()?)))
            })
            .collect();
        let upsert = self.record(new.clone(), version, properties, false);
        Some(if new == old {
            vec![upsert]
        } else {
            vec![self.record(old, version, BTreeMap::new(), true), upsert]
        })
    }

    fn record(
        &self,
        external_id: String,
        version: &str,
        properties: BTreeMap<String, PropertyValue>,
        deleted: bool,
    ) -> SourceRecord {
        SourceRecord {
            source: String::new(),
            source_instance: String::new(),
            display_name: external_id.clone(),
            external_id,
            source_version: version.to_owned(),
            type_name: self.record_kind.to_owned(),
            payload_digest: digest_of(&properties),
            properties,
            deleted,
            observed_at_ms: self.now_ms,
            source_sequence: None,
            payload: None,
            object_key: None,
        }
    }
}

/// The key's values in column order, percent-encoded and joined by `~`;
/// `None` when there is no key or a value is null or empty.
fn external_id<'a>(
    key: impl ExactSizeIterator<Item = (&'a String, Option<&'a str>)>,
) -> Option<String> {
    if key.len() == 0 {
        return None;
    }
    key.map(|(_, value)| value.filter(|value| !value.is_empty()).map(percent_encode))
        .collect::<Option<Vec<_>>>()
        .map(|parts| parts.join("~"))
}
