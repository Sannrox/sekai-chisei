//! The MySQL capture family (ADR 0170): one session over the socket the
//! runtime already dialed, reading the server's row-based binary log.
//!
//! - [`connect`] switches to TLS before it sends anything about the
//!   account, verifies the server's certificate against the system roots
//!   plus the operator's CA, and authenticates with `caching_sha2_password`
//!   only.
//! - [`check`] names what the server lacks for capture before any data is
//!   read: MySQL 8.0 or newer, a binary log of full rows with full column
//!   metadata, GTIDs, a table with a primary key whose every change the log
//!   carries, and an account that may read the log.
//! - [`changes`] reads one bounded page of the log after the transactions
//!   the plane holds. The server keeps no state for the reader: a restarted
//!   child, or one on another server of the same replication group, asks
//!   for whatever the plane's set lacks.
//! - [`snapshot`] reads one page of the table in key order, after the
//!   transactions executed when the snapshot began, which the feed then
//!   replays from.
//!
//! Every refusal is a [`Refusal`] naming the reason, a server setting by
//! its own name; none carries a server message, a value or the credential.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use mysql_common::auth::plugins::caching_sha2_password::scramble_sha256;
use mysql_common::collations::CollationId;
use mysql_common::constants::CapabilityFlags;
use mysql_common::io::ParseBuf;
use mysql_common::packets::{
    AuthPlugin, BinlogDumpFlags, ComBinlogDumpGtid, HandshakePacket, HandshakeResponse, SslRequest,
};
use mysql_common::proto::{MyDeserialize, MySerialize};
use native_tls::TlsStream;
use serde::Deserialize;

use crate::binlog::{MAX_EVENT_BYTES, Reader};
use crate::gtid::GtidSet;
pub use crate::link::Refusal;
use crate::link::{bound_setup, emit, secure};
use crate::output;
use crate::row::{Values, hex};

/// This family's output line; a position is a set of transactions.
type Line = output::Line<String>;

/// How long a page may scan a log that never touches the table. The
/// runtime stops a child that runs for 30 seconds.
const SCAN_BUDGET: Duration = Duration::from_secs(15);

/// The most bytes one packet carries; a longer payload continues in the
/// next.
const PACKET_BYTES: usize = 0xFF_FFFF;

/// A dump's sender id, in the half no configured server is likely to use,
/// so two readers never share one.
const READER_ID: u32 = 0x8000_0000;

/// The MySQL part of the start message.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The name the server's certificate must carry.
    pub server_name: String,
    pub user: String,
    pub database: String,
    pub table: String,
    /// The operator's CA (PEM), trusted beside the system roots.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// The transactions the plane holds, or a snapshot reads after; `None`
    /// starts a new snapshot.
    #[serde(default)]
    pub position: Option<String>,
    /// The key of the last row the plane holds, its values in column-name
    /// order. `changes` reads it again to move a quiet table's position.
    #[serde(default)]
    pub key: Option<Vec<String>>,
    /// `changes`: the most transactions one page carries.
    #[serde(default)]
    pub max_commits: u32,
    /// `snapshot`: the most rows one page carries.
    #[serde(default)]
    pub max_rows: u32,
    /// `changes`: move a quiet table's position once a transaction it
    /// lacks is this old.
    #[serde(default)]
    pub stale_after_secs: u32,
}

/// One authenticated session.
pub struct Session {
    stream: TlsStream<TcpStream>,
    sequence: u8,
    /// The server's id for this session.
    id: u32,
    version: String,
}

/// A server error, kept to its number.
#[derive(Debug, PartialEq)]
struct ServerError(u16);

/// The rows of a query, each column as text or `None` for a null.
type Rows = Vec<Vec<Option<String>>>;

/// Opens a session on `socket`, already connected to the Source's
/// database by the runtime.
pub fn connect(
    mut socket: TcpStream,
    settings: &Settings,
    password: &str,
) -> Result<Session, Refusal> {
    bound_setup(&socket)?;
    let mut sequence = 0;
    let greeting = read_payload(&mut socket, &mut sequence, PACKET_BYTES)?;
    if greeting.first() == Some(&0xFF) {
        return Err(startup_error(&greeting));
    }
    let greeting = HandshakePacket::deserialize((), &mut ParseBuf(&greeting))
        .map_err(|_| Refusal("protocol_violation"))?;
    if !greeting
        .capabilities()
        .contains(CapabilityFlags::CLIENT_SSL)
    {
        return Err(Refusal("tls_refused"));
    }
    let capabilities = CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SSL
        | CapabilityFlags::CLIENT_LONG_PASSWORD
        | CapabilityFlags::CLIENT_LONG_FLAG
        | CapabilityFlags::CLIENT_TRANSACTIONS
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB;
    let max_packet = MAX_EVENT_BYTES as u32;
    let mut request = Vec::new();
    SslRequest::new(
        capabilities,
        max_packet,
        CollationId::UTF8MB4_GENERAL_CI as u8,
    )
    .serialize(&mut request);
    write_payload(&mut socket, &mut sequence, &request)?;
    let mut session = Session {
        stream: secure(socket, &settings.server_name, settings.ca_pem.as_deref())?,
        sequence,
        id: greeting.connection_id(),
        version: greeting.server_version_str().into_owned(),
    };
    let offered = matches!(
        greeting.auth_plugin(),
        Some(AuthPlugin::CachingSha2Password)
    );
    let mut response = Vec::new();
    HandshakeResponse::new(
        offered
            .then(|| scramble(&greeting.nonce(), password))
            .transpose()?,
        (8, 0, 0),
        Some(settings.user.as_bytes()),
        Some(settings.database.as_bytes()),
        Some(AuthPlugin::CachingSha2Password),
        capabilities,
        None,
        max_packet,
    )
    .serialize(&mut response);
    session.write(&response)?;
    session.authenticate(password)?;
    // Values as the feed writes them, whatever the server's defaults.
    session.query("SET NAMES utf8mb4")?;
    session.query("SET SESSION time_zone = '+00:00', sql_mode = ''")?;
    Ok(session)
}

/// Refuses a database that cannot capture, naming what it lacks.
pub fn check(session: &mut Session, settings: &Settings) -> Result<(), Refusal> {
    ready(session, settings)?;
    let executed = session.executed()?;
    session.dump(&executed)?;
    session.event().map(|_| ())
}

/// What [`check`] asks before it tries to read the log.
fn ready(session: &mut Session, settings: &Settings) -> Result<Table, Refusal> {
    let major = session.version.split('.').next();
    if session.version.contains("MariaDB") {
        return Err(Refusal("server_unsupported"));
    }
    if major
        .and_then(|major| major.parse::<u32>().ok())
        .is_none_or(|major| major < 8)
    {
        return Err(Refusal("server_version_unsupported"));
    }
    let variables: BTreeMap<String, String> = session
        .query(
            "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('log_bin', 'binlog_format', \
             'binlog_row_image', 'binlog_row_metadata', 'binlog_row_value_options', \
             'gtid_mode', 'log_replica_updates', 'log_slave_updates')",
        )?
        .into_iter()
        .filter_map(|row| match <[_; 2]>::try_from(row) {
            Ok([Some(name), value]) => Some((name, value.unwrap_or_default())),
            _ => None,
        })
        .collect();
    settings_capture(&variables)?;
    session.log_is_unfiltered(&settings.database)?;
    session.table(settings)
}

/// Refuses server settings whose log would miss or shorten a change. A
/// variable the server does not have is not one it can get wrong.
fn settings_capture(variables: &BTreeMap<String, String>) -> Result<(), Refusal> {
    for (name, wanted, reason) in [
        ("log_bin", "ON", "log_bin_off"),
        ("binlog_format", "ROW", "binlog_format_not_row"),
        ("binlog_row_image", "FULL", "binlog_row_image_not_full"),
        (
            "binlog_row_metadata",
            "FULL",
            "binlog_row_metadata_not_full",
        ),
        (
            "binlog_row_value_options",
            "",
            "binlog_row_value_options_not_empty",
        ),
        ("gtid_mode", "ON", "gtid_mode_not_on"),
        ("log_replica_updates", "ON", "log_replica_updates_off"),
        ("log_slave_updates", "ON", "log_replica_updates_off"),
    ] {
        if variables
            .get(name)
            .is_some_and(|value| !value.eq_ignore_ascii_case(wanted))
        {
            return Err(Refusal(reason));
        }
    }
    Ok(())
}

/// Reads one page of changes after `settings.position` into `out`.
///
/// The page ends after `max_commits` transactions that changed the table,
/// or `caught_up` at the end of the log. A page without a change leaves
/// the plane's position behind, where the server would one day purge the
/// log it needs. So once a transaction the plane lacks is
/// `stale_after_secs` old, or the page has scanned for [`SCAN_BUDGET`], it
/// ends with the row at `settings.key` as it is now (or `gone`) and a
/// `commit` at the last transaction read: an upsert that changes nothing
/// the feed will not bring up to date, and moves the position.
pub fn changes(
    session: &mut Session,
    settings: &Settings,
    out: &mut impl Write,
) -> Result<(), Refusal> {
    let position = settings
        .position
        .as_deref()
        .and_then(GtidSet::parse)
        .filter(|position| !position.is_empty() && settings.max_commits > 0)
        .ok_or(Refusal("invalid_config"))?;
    let table = ready(session, settings)?;
    session.log_reaches(&position)?;
    // Read before the log, so a change the row shows is one the page
    // reads or a later page replays.
    let again = match &settings.key {
        Some(key) => {
            let key = table.key_in_index_order(key)?;
            Some(match session.rows_at(&table, &key)?.pop() {
                Some((key, row)) => Line::Row { key, row },
                None => Line::Gone {
                    key: table.key_of(&key),
                },
            })
        }
        None => None,
    };
    let now: u32 = session
        .single("SELECT UNIX_TIMESTAMP()")?
        .and_then(|now| now.parse().ok())
        .ok_or(Refusal("protocol_violation"))?;
    session.dump(&position)?;
    let started = Instant::now();
    let mut reader = Reader::new(&table.database, &table.name, position);
    let caught_up = loop {
        let read = match session.event() {
            Ok(Some(event)) => reader.read(&event, &mut |line| emit(out, &line)),
            Ok(None) if !reader.between() => Err(Refusal("connection_closed")),
            Ok(None) => break true,
            Err(refusal) => Err(refusal),
        };
        if let Err(refusal) = read {
            // The transactions before it are whole: hand them over, and
            // let the next page name what stopped this one.
            if reader.commits() > 0 && !reader.unfinished() && refusal != Refusal("output_closed") {
                return Ok(());
            }
            return Err(refusal);
        }
        if reader.commits() == settings.max_commits {
            return Ok(());
        }
        let can_end = reader.commits() > 0 || again.is_some() && reader.last().is_some();
        if reader.between() && can_end && started.elapsed() > SCAN_BUDGET {
            break false;
        }
    };
    let stale = reader
        .first_seen()
        .is_some_and(|seen| now.saturating_sub(seen) >= settings.stale_after_secs);
    if reader.commits() == 0
        && (stale || !caught_up)
        && let (Some(again), Some(last)) = (&again, reader.last())
    {
        emit(out, again)?;
        emit(
            out,
            &Line::Commit {
                commit_lsn: last.to_string(),
                end_lsn: reader.executed().to_string(),
            },
        )?;
    }
    if caught_up {
        emit(
            out,
            &Line::CaughtUp {
                wal_end: reader.executed().to_string(),
            },
        )?;
    }
    Ok(())
}

/// Reads one snapshot page into `out`: the rows after `settings.key` in key
/// order, read after the snapshot's position, which the feed then replays
/// from (ADR 0170, option B of #3083).
///
/// A new snapshot (no `position`) takes the transactions executed so far,
/// before it reads a row. The rows are whatever the table holds when the
/// page reads them, possibly changed after the position: every row is a
/// keyed upsert, and the feed replays every change after the position. An
/// empty table is refused as `table_empty`. When no row follows the
/// starting key, the page carries that key's row again, or `gone` when it
/// was deleted, so no page is empty.
pub fn snapshot(
    session: &mut Session,
    settings: &Settings,
    out: &mut impl Write,
) -> Result<(), Refusal> {
    if settings.max_rows == 0 {
        return Err(Refusal("invalid_config"));
    }
    let table = ready(session, settings)?;
    let position = match &settings.position {
        None => session.executed()?,
        Some(position) => {
            let position = GtidSet::parse(position).ok_or(Refusal("invalid_config"))?;
            session.log_reaches(&position)?;
            position
        }
    };
    emit(
        out,
        &Line::SnapshotAt {
            lsn: position.to_string(),
        },
    )?;
    let after = settings
        .key
        .as_deref()
        .map(|key| table.key_in_index_order(key))
        .transpose()?;
    let limit = u64::from(settings.max_rows) + 1;
    let sql = table.select(after.as_deref(), Bound::After, Some(limit))?;
    let mut rows = session.query(&sql)?;
    let complete = rows.len() as u64 <= u64::from(settings.max_rows);
    rows.truncate(settings.max_rows as usize);
    let mut rows = rows
        .into_iter()
        .map(|values| table.row(values))
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        let after = after.ok_or(Refusal("table_empty"))?;
        rows = session.rows_at(&table, &after)?;
        if rows.is_empty() {
            emit(
                out,
                &Line::Gone {
                    key: table.key_of(&after),
                },
            )?;
        }
    }
    for (key, row) in rows {
        emit(out, &Line::Row { key, row })?;
    }
    emit(out, &Line::SnapshotEnd { complete })
}

/// The Source's table, as a snapshot reads it.
#[derive(Debug, PartialEq)]
struct Table {
    /// Both names as the server, and so its log, spells them.
    database: String,
    name: String,
    /// In table order.
    columns: Vec<Column>,
    /// The primary key's places in `columns`, in index order.
    key: Vec<usize>,
}

#[derive(Debug, PartialEq)]
struct Column {
    name: String,
    kind: Kind,
}

/// How a column is read so that its text is the one the log's value makes
/// ([`crate::binlog`]), and how a key value of it is written back.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    /// Integers and decimals.
    Number,
    Float,
    Double,
    Text,
    Bytes,
    /// Dates and times.
    Moment,
    /// Enums and sets.
    Choice,
    Bits,
    Json,
}

impl Kind {
    fn of(data_type: &str) -> Option<Self> {
        Some(match data_type {
            "tinyint" | "smallint" | "mediumint" | "int" | "bigint" | "decimal" => Self::Number,
            "float" => Self::Float,
            "double" => Self::Double,
            "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" => Self::Text,
            "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob"
            | "geometry" | "point" | "linestring" | "polygon" | "multipoint"
            | "multilinestring" | "multipolygon" | "geomcollection" | "geometrycollection"
            | "vector" => Self::Bytes,
            "date" | "datetime" | "timestamp" | "time" | "year" => Self::Moment,
            "enum" | "set" => Self::Choice,
            "bit" => Self::Bits,
            "json" => Self::Json,
            _ => return None,
        })
    }

    fn select(self, column: &str) -> String {
        match self {
            // Without the zeros a ZEROFILL column is shown with.
            Self::Number | Self::Bits => format!("{column} + 0"),
            // In full, not to the six digits a FLOAT is shown with.
            Self::Float => format!("{column} + 0e0"),
            Self::Bytes => format!("HEX({column})"),
            Self::Double | Self::Text | Self::Moment | Self::Choice | Self::Json => column.into(),
        }
    }

    fn text(self, value: String) -> Result<String, Refusal> {
        let malformed = Refusal("protocol_violation");
        Ok(match self {
            Self::Float => {
                let number: f64 = value.parse().map_err(|_| malformed)?;
                (number as f32).to_string()
            }
            Self::Double => {
                let number: f64 = value.parse().map_err(|_| malformed)?;
                number.to_string()
            }
            Self::Bytes => "0x".to_owned() + &value.to_ascii_lowercase(),
            Self::Json => serde_json::from_str::<serde_json::Value>(&value)
                .map_err(|_| malformed)?
                .to_string(),
            _ => value,
        })
    }

    /// A key value as a literal that its column's index can look up. It
    /// comes back from the plane's cursor, so nothing in it is SQL.
    fn literal(self, value: &str) -> Result<String, Refusal> {
        let invalid = Refusal("invalid_config");
        match self {
            Self::Number => {
                let digits = value.strip_prefix('-').unwrap_or(value);
                let plain = digits.bytes().all(|b| b.is_ascii_digit() || b == b'.');
                (plain && !digits.is_empty())
                    .then(|| value.to_owned())
                    .ok_or(invalid)
            }
            Self::Moment => {
                let plain = |b: u8| b.is_ascii_digit() || b"-: .".contains(&b);
                value
                    .bytes()
                    .all(plain)
                    .then(|| format!("'{value}'"))
                    .ok_or(invalid)
            }
            Self::Text => Ok(text_literal(value)),
            Self::Bytes => value
                .strip_prefix("0x")
                .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|hex| format!("X'{hex}'"))
                .ok_or(invalid),
            _ => Err(Refusal("key_type_unsupported")),
        }
    }
}

/// Which rows a page reads, by their key.
#[derive(Clone, Copy)]
enum Bound {
    After,
    At,
}

impl Table {
    /// `SELECT` the rows after or at `key` (all rows without one), in key
    /// order.
    fn select(
        &self,
        key: Option<&[String]>,
        bound: Bound,
        limit: Option<u64>,
    ) -> Result<String, Refusal> {
        let columns: Vec<_> = self
            .columns
            .iter()
            .map(|column| column.kind.select(&identifier(&column.name)))
            .collect();
        let names: Vec<_> = self
            .key
            .iter()
            .map(|at| identifier(&self.columns[*at].name))
            .collect();
        let mut sql = format!(
            "SELECT {} FROM {}.{}",
            columns.join(", "),
            identifier(&self.database),
            identifier(&self.name)
        );
        if let Some(key) = key {
            let same = self
                .key
                .iter()
                .zip(key)
                .zip(&names)
                .map(|((at, value), name)| Ok((name, self.columns[*at].kind.literal(value)?)))
                .collect::<Result<Vec<_>, Refusal>>()?;
            let equal = |pairs: &[(&String, String)]| {
                pairs
                    .iter()
                    .map(|(name, value)| format!("{name} = {value}"))
                    .collect::<Vec<_>>()
            };
            let condition = match bound {
                Bound::At => equal(&same).join(" AND "),
                // Written out, since the server does not look up a row
                // comparison in the index.
                Bound::After => (0..same.len())
                    .map(|last| {
                        let mut all = equal(&same[..last]);
                        all.push(format!("{} > {}", same[last].0, same[last].1));
                        format!("({})", all.join(" AND "))
                    })
                    .collect::<Vec<_>>()
                    .join(" OR "),
            };
            sql += &format!(" WHERE {condition}");
        }
        sql += &format!(" ORDER BY {}", names.join(", "));
        if let Some(limit) = limit {
            sql += &format!(" LIMIT {limit}");
        }
        Ok(sql)
    }

    /// Key values given in column-name order, reordered to index order.
    fn key_in_index_order(&self, by_name: &[String]) -> Result<Vec<String>, Refusal> {
        let name = |at: &usize| self.columns[*at].name.as_str();
        let mut names: Vec<_> = self.key.iter().map(name).collect();
        names.sort_unstable();
        if by_name.len() != names.len() {
            return Err(Refusal("invalid_config"));
        }
        let by_name: BTreeMap<_, _> = names.into_iter().zip(by_name).collect();
        Ok(self
            .key
            .iter()
            .map(|at| by_name[name(at)].clone())
            .collect())
    }

    /// The key columns mapped to `values`, given in index order.
    fn key_of(&self, values: &[String]) -> Values {
        self.key
            .iter()
            .map(|at| self.columns[*at].name.clone())
            .zip(values.iter().cloned().map(Some))
            .collect()
    }

    /// One selected row as its key and its columns.
    fn row(&self, values: Vec<Option<String>>) -> Result<(Values, Values), Refusal> {
        if values.len() != self.columns.len() {
            return Err(Refusal("protocol_violation"));
        }
        let row = self
            .columns
            .iter()
            .zip(values)
            .map(|(column, value)| {
                let value = value.map(|value| column.kind.text(value)).transpose()?;
                Ok((column.name.clone(), value))
            })
            .collect::<Result<Values, Refusal>>()?;
        let key = self
            .key
            .iter()
            .map(|at| &self.columns[*at].name)
            .map(|name| (name.clone(), row.get(name).cloned().flatten()))
            .collect();
        Ok((key, row))
    }
}

/// A name from the server's catalog as a quoted identifier.
fn identifier(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// Text as a literal in digits, so nothing in it is SQL.
fn text_literal(value: &str) -> String {
    format!("_utf8mb4 X'{}'", &hex(value.as_bytes())[2..])
}

impl Session {
    /// Answers the server until it accepts the account. Only
    /// `caching_sha2_password` is answered; the password itself crosses
    /// only when that method asks, inside the verified TLS session.
    fn authenticate(&mut self, password: &str) -> Result<(), Refusal> {
        let violation = Refusal("protocol_violation");
        let mut switched = false;
        loop {
            let packet = self.read()?;
            match packet.split_first().ok_or(violation)? {
                (0x00, _) => return Ok(()),
                (0xFF, _) => return Err(startup_error(&packet)),
                (0xFE, request) if !switched => {
                    switched = true;
                    let mut parts = request.splitn(2, |byte| *byte == 0);
                    if parts.next() != Some(b"caching_sha2_password") {
                        return Err(Refusal("auth_method_unsupported"));
                    }
                    let nonce = parts.next().ok_or(violation)?;
                    let answer = scramble(nonce, password)?;
                    self.write(&answer)?;
                }
                // The server knows the password's hash: its OK follows.
                (0x01, [0x03]) => {}
                (0x01, [0x04]) => {
                    let mut answer = password.as_bytes().to_vec();
                    answer.push(0);
                    self.write(&answer)?;
                }
                _ => return Err(Refusal("auth_method_unsupported")),
            }
        }
    }

    /// Refuses a log that leaves the database out.
    fn log_is_unfiltered(&mut self, database: &str) -> Result<(), Refusal> {
        // Renamed in 8.2; the old name is gone in 8.4.
        let status = match self.try_query("SHOW BINARY LOG STATUS")? {
            Err(ServerError(1064)) => self.query("SHOW MASTER STATUS")?,
            status => status.map_err(|error| error.refusal())?,
        };
        let row = status.first().ok_or(Refusal("log_bin_off"))?;
        let list = |at: usize| row.get(at).cloned().flatten().unwrap_or_default();
        let (logged, ignored) = (list(2), list(3));
        let names = |list: &str| list.split(',').any(|name| name == database);
        if !logged.is_empty() && !names(&logged) || names(&ignored) {
            return Err(Refusal("binlog_filtered"));
        }
        Ok(())
    }

    /// The Source's table: a base table with a primary key, every column
    /// of a type the feed can write as a query does.
    fn table(&mut self, settings: &Settings) -> Result<Table, Refusal> {
        let violation = Refusal("protocol_violation");
        let wanted = format!(
            "TABLE_SCHEMA = {} AND TABLE_NAME = {}",
            text_literal(&settings.database),
            text_literal(&settings.table)
        );
        let found = self.query(&format!(
            "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES \
             WHERE {wanted}"
        ))?;
        let (database, name) = match found.first().map(Vec::as_slice) {
            None => return Err(Refusal("table_missing")),
            Some([Some(database), Some(name), Some(kind)]) if kind == "BASE TABLE" => {
                (database.clone(), name.clone())
            }
            _ => return Err(Refusal("not_a_table")),
        };
        let mut columns = Vec::new();
        for row in self.query(&format!(
            "SELECT COLUMN_NAME, DATA_TYPE, CHARACTER_SET_NAME FROM information_schema.COLUMNS \
             WHERE {wanted} ORDER BY ORDINAL_POSITION"
        ))? {
            let [Some(name), Some(data_type), charset] =
                <[_; 3]>::try_from(row).map_err(|_| violation)?
            else {
                return Err(violation);
            };
            let kind = Kind::of(&data_type).ok_or(Refusal("column_type_unsupported"))?;
            // The log carries a column's own bytes; these are UTF-8.
            if let Some(charset) = charset
                && !matches!(charset.as_str(), "utf8mb4" | "utf8mb3" | "utf8" | "ascii")
                && kind != Kind::Bytes
            {
                return Err(Refusal("column_charset_unsupported"));
            }
            columns.push(Column { name, kind });
        }
        let mut key = Vec::new();
        for row in self.query(&format!(
            "SELECT COLUMN_NAME FROM information_schema.STATISTICS \
             WHERE {wanted} AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX"
        ))? {
            let name = row.into_iter().next().flatten().ok_or(violation)?;
            let at = columns
                .iter()
                .position(|column| column.name == name)
                .ok_or(violation)?;
            if !matches!(
                columns[at].kind,
                Kind::Number | Kind::Text | Kind::Bytes | Kind::Moment
            ) {
                return Err(Refusal("key_type_unsupported"));
            }
            key.push(at);
        }
        if key.is_empty() {
            return Err(Refusal("primary_key_missing"));
        }
        // The storage engine applies these itself, and the log does not
        // say so.
        let cascades = self.query(&format!(
            "SELECT 1 FROM information_schema.REFERENTIAL_CONSTRAINTS \
             WHERE CONSTRAINT_SCHEMA = {} AND TABLE_NAME = {} \
             AND (UPDATE_RULE IN ('CASCADE', 'SET NULL') OR DELETE_RULE IN ('CASCADE', 'SET NULL'))",
            text_literal(&settings.database),
            text_literal(&settings.table)
        ))?;
        if !cascades.is_empty() {
            return Err(Refusal("foreign_key_cascade_unsupported"));
        }
        Ok(Table {
            database,
            name,
            columns,
            key,
        })
    }

    /// The transactions executed so far.
    fn executed(&mut self) -> Result<GtidSet, Refusal> {
        let text = self
            .single("SELECT @@GLOBAL.gtid_executed")?
            .unwrap_or_default();
        let executed = GtidSet::parse(&text).ok_or(Refusal("protocol_violation"))?;
        // The plane's cursor names at least one transaction.
        if executed.is_empty() {
            return Err(Refusal("no_transaction_executed"));
        }
        Ok(executed)
    }

    /// Refuses a position whose next transactions the server has purged
    /// (the ADR 0118 retention loss), or one this server never reached.
    fn log_reaches(&mut self, position: &GtidSet) -> Result<(), Refusal> {
        let answer = self.query(&format!(
            "SELECT GTID_SUBSET(@@GLOBAL.gtid_purged, '{position}'), \
             GTID_SUBSET('{position}', @@GLOBAL.gtid_executed)"
        ))?;
        match answer.first().map(Vec::as_slice) {
            Some([Some(kept), Some(reached)]) => match (kept.as_str(), reached.as_str()) {
                ("1", "1") => Ok(()),
                (_, "1") => Err(Refusal("retention_lost")),
                _ => Err(Refusal("position_unknown")),
            },
            _ => Err(Refusal("protocol_violation")),
        }
    }

    /// The row whose key is exactly `key`, given in index order. A
    /// collation can find one that only compares equal; that is another
    /// row to the plane.
    fn rows_at(&mut self, table: &Table, key: &[String]) -> Result<Vec<(Values, Values)>, Refusal> {
        let wanted = table.key_of(key);
        let mut rows = self
            .query(&table.select(Some(key), Bound::At, None)?)?
            .into_iter()
            .map(|values| table.row(values))
            .collect::<Result<Vec<_>, _>>()?;
        rows.retain(|(key, _)| *key == wanted);
        Ok(rows)
    }

    /// Asks for the log after `position`, up to its current end. The
    /// session carries nothing else afterwards.
    fn dump(&mut self, position: &GtidSet) -> Result<(), Refusal> {
        // Both names: the server renamed it. TLS already protects events.
        self.query("SET @source_binlog_checksum = 'NONE', @master_binlog_checksum = 'NONE'")?;
        let mut command = Vec::new();
        ComBinlogDumpGtid::new(self.id | READER_ID)
            // Where every log file's first event starts.
            .with_pos(4_u64)
            .with_sids(position.sids())
            .with_flags(BinlogDumpFlags::BINLOG_DUMP_NON_BLOCK)
            .serialize(&mut command);
        self.sequence = 0;
        self.write(&command)
    }

    /// The next log event, `None` at the log's end.
    fn event(&mut self) -> Result<Option<Vec<u8>>, Refusal> {
        let mut packet = self.read()?;
        match packet.first() {
            Some(0x00) => {
                packet.remove(0);
                Ok(Some(packet))
            }
            Some(0xFE) if packet.len() < 9 => Ok(None),
            Some(0xFF) => Err(match error_code(&packet) {
                1227 | 1045 => Refusal("replication_permission_missing"),
                _ => Refusal("stream_failed"),
            }),
            _ => Err(Refusal("protocol_violation")),
        }
    }

    /// Runs `sql` and returns its rows.
    fn query(&mut self, sql: &str) -> Result<Rows, Refusal> {
        self.try_query(sql)?.map_err(|error| error.refusal())
    }

    /// The first column of the one row `sql` returns.
    fn single(&mut self, sql: &str) -> Result<Option<String>, Refusal> {
        Ok(self
            .query(sql)?
            .into_iter()
            .next()
            .and_then(|row| row.into_iter().next())
            .flatten())
    }

    /// Like [`Session::query`], keeping a server error for the caller.
    fn try_query(&mut self, sql: &str) -> Result<Result<Rows, ServerError>, Refusal> {
        let mut command = vec![0x03];
        command.extend_from_slice(sql.as_bytes());
        self.sequence = 0;
        self.write(&command)?;
        let first = self.read()?;
        match first.first() {
            Some(0x00) => return Ok(Ok(Vec::new())),
            Some(0xFF) => return Ok(Err(ServerError(error_code(&first)))),
            // 0xFB asks for a local file.
            None | Some(0xFB) => return Err(Refusal("protocol_violation")),
            Some(_) => {}
        }
        // The columns' descriptions, up to their end marker.
        while !is_end(&self.read()?) {}
        let mut rows = Vec::new();
        loop {
            let packet = self.read()?;
            if is_end(&packet) {
                return Ok(Ok(rows));
            }
            if packet.first() == Some(&0xFF) {
                return Ok(Err(ServerError(error_code(&packet))));
            }
            rows.push(row(&packet)?);
        }
    }

    fn read(&mut self) -> Result<Vec<u8>, Refusal> {
        read_payload(&mut self.stream, &mut self.sequence, MAX_EVENT_BYTES + 1)
    }

    fn write(&mut self, payload: &[u8]) -> Result<(), Refusal> {
        write_payload(&mut self.stream, &mut self.sequence, payload)
    }
}

/// One whole payload, joined from its packets, at most `limit` bytes.
fn read_payload(
    stream: &mut impl Read,
    sequence: &mut u8,
    limit: usize,
) -> Result<Vec<u8>, Refusal> {
    let mut payload = Vec::new();
    loop {
        let mut header = [0; 4];
        read_exact(stream, &mut header)?;
        if header[3] != *sequence {
            return Err(Refusal("protocol_violation"));
        }
        *sequence = sequence.wrapping_add(1);
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        // Checked before the body is buffered.
        if payload.len() + len > limit {
            return Err(Refusal("oversize"));
        }
        let start = payload.len();
        payload.resize(start + len, 0);
        read_exact(stream, &mut payload[start..])?;
        if len < PACKET_BYTES {
            return Ok(payload);
        }
    }
}

fn read_exact(stream: &mut impl Read, buffer: &mut [u8]) -> Result<(), Refusal> {
    stream
        .read_exact(buffer)
        .map_err(|error| match error.kind() {
            ErrorKind::OutOfMemory => Refusal("oversize"),
            _ => Refusal("connection_closed"),
        })
}

/// Sends a payload, which every caller keeps under one packet.
fn write_payload(
    stream: &mut impl Write,
    sequence: &mut u8,
    payload: &[u8],
) -> Result<(), Refusal> {
    if payload.len() >= PACKET_BYTES {
        return Err(Refusal("invalid_config"));
    }
    let mut packet = (payload.len() as u32).to_le_bytes().to_vec();
    packet[3] = *sequence;
    packet.extend_from_slice(payload);
    *sequence = sequence.wrapping_add(1);
    stream
        .write_all(&packet)
        .and_then(|()| stream.flush())
        .map_err(|_| Refusal("connection_closed"))
}

/// The proof of `password` for the server's 20-byte nonce; empty for an
/// empty password.
fn scramble(nonce: &[u8], password: &str) -> Result<Vec<u8>, Refusal> {
    let nonce = nonce
        .get(..20)
        .and_then(|nonce| nonce.try_into().ok())
        .ok_or(Refusal("protocol_violation"))?;
    Ok(scramble_sha256(nonce, password.as_bytes()).map_or_else(Vec::new, Vec::from))
}

/// The end of a result's columns or rows. A row can start with the same
/// byte only when it is far longer.
fn is_end(packet: &[u8]) -> bool {
    packet.first() == Some(&0xFE) && packet.len() < 9
}

fn error_code(packet: &[u8]) -> u16 {
    match packet {
        [_, low, high, ..] => u16::from_le_bytes([*low, *high]),
        _ => 0,
    }
}

/// A refused connection or account.
fn startup_error(packet: &[u8]) -> Refusal {
    match error_code(packet) {
        1045 | 1698 | 1862 | 3118 => Refusal("auth_failed"),
        1251 | 3159 => Refusal("auth_method_unsupported"),
        1044 => Refusal("permission_missing"),
        1049 => Refusal("database_missing"),
        // Too many connections, for now.
        1040 | 1203 | 1226 => Refusal("connection_closed"),
        _ => Refusal("startup_failed"),
    }
}

impl ServerError {
    fn refusal(&self) -> Refusal {
        match self.0 {
            1044 | 1142 | 1143 => Refusal("permission_missing"),
            1227 => Refusal("replication_permission_missing"),
            1146 => Refusal("table_missing"),
            1053 | 1317 => Refusal("connection_closed"),
            _ => Refusal("query_failed"),
        }
    }
}

/// The columns of one result row as text, `None` for a null.
fn row(packet: &[u8]) -> Result<Vec<Option<String>>, Refusal> {
    let malformed = Refusal("protocol_violation");
    let mut rest = packet;
    let mut row = Vec::new();
    while let Some((first, after)) = rest.split_first() {
        let extra = match first {
            0xFB => {
                row.push(None);
                rest = after;
                continue;
            }
            0xFC => 2,
            0xFD => 3,
            0xFE => 8,
            0xFF => return Err(malformed),
            _ => 0,
        };
        let (len, after) = if extra == 0 {
            (usize::from(*first), after)
        } else {
            let (digits, after) = after.split_at_checked(extra).ok_or(malformed)?;
            let len = digits
                .iter()
                .rev()
                .fold(0u64, |len, digit| len << 8 | u64::from(*digit));
            (usize::try_from(len).map_err(|_| malformed)?, after)
        };
        let (value, after) = after.split_at_checked(len).ok_or(malformed)?;
        let value = std::str::from_utf8(value).map_err(|_| Refusal("not_utf8"))?;
        row.push(Some(value.to_owned()));
        rest = after;
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Table {
        let column = |name: &str, kind| Column {
            name: name.into(),
            kind,
        };
        Table {
            database: "shop".into(),
            name: "it`ems".into(),
            columns: vec![
                column("region", Kind::Text),
                column("id", Kind::Number),
                column("blob", Kind::Bytes),
            ],
            key: vec![0, 1],
        }
    }

    /// A key read back from the cursor cannot break out of its literal.
    #[test]
    fn a_page_reads_after_the_key_in_index_order() {
        let table = table();
        let after = table
            .key_in_index_order(&["7".into(), r"e'\".into()])
            .unwrap();
        assert_eq!(after, [r"e'\", "7"]);
        assert_eq!(
            table.select(Some(&after), Bound::After, Some(3)).unwrap(),
            "SELECT `region`, `id` + 0, HEX(`blob`) FROM `shop`.`it``ems` \
             WHERE (`region` > _utf8mb4 X'65275c') \
             OR (`region` = _utf8mb4 X'65275c' AND `id` > 7) ORDER BY `region`, `id` LIMIT 3"
        );
        assert_eq!(
            table.select(Some(&after), Bound::At, None).unwrap(),
            "SELECT `region`, `id` + 0, HEX(`blob`) FROM `shop`.`it``ems` \
             WHERE `region` = _utf8mb4 X'65275c' AND `id` = 7 ORDER BY `region`, `id`"
        );
        let injected = ["x".to_owned(), "1 OR 1=1".to_owned()];
        assert!(table.select(Some(&injected), Bound::At, None).is_err());
        for (kind, value) in [
            (Kind::Moment, "2024' OR '1"),
            (Kind::Bytes, "0x0'"),
            (Kind::Bytes, "00"),
            (Kind::Number, ""),
            (Kind::Json, "1"),
        ] {
            assert!(kind.literal(value).is_err(), "{value}");
        }
    }

    #[test]
    fn the_setting_that_blocks_capture_is_named() {
        let good = [
            ("log_bin", "ON"),
            ("binlog_format", "ROW"),
            ("binlog_row_image", "FULL"),
            ("binlog_row_metadata", "FULL"),
            ("binlog_row_value_options", ""),
            ("gtid_mode", "ON"),
        ];
        let with = |name: &str, value: &str| {
            let mut variables: BTreeMap<_, _> = good
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .into();
            variables.insert(name.into(), value.into());
            settings_capture(&variables)
        };
        assert_eq!(with("gtid_mode", "ON"), Ok(()));
        for (name, value, reason) in [
            ("log_bin", "OFF", "log_bin_off"),
            ("binlog_format", "MIXED", "binlog_format_not_row"),
            ("binlog_format", "STATEMENT", "binlog_format_not_row"),
            ("binlog_row_image", "MINIMAL", "binlog_row_image_not_full"),
            (
                "binlog_row_metadata",
                "MINIMAL",
                "binlog_row_metadata_not_full",
            ),
            (
                "binlog_row_value_options",
                "PARTIAL_JSON",
                "binlog_row_value_options_not_empty",
            ),
            ("gtid_mode", "ON_PERMISSIVE", "gtid_mode_not_on"),
            ("log_replica_updates", "OFF", "log_replica_updates_off"),
        ] {
            assert_eq!(with(name, value), Err(Refusal(reason)));
        }
    }

    #[test]
    fn rows_are_text_or_null_and_never_run_short() {
        assert_eq!(
            row(b"\x02ok\xfb\x00\xfc\x01\x00x"),
            Ok(vec![
                Some("ok".into()),
                None,
                Some(String::new()),
                Some("x".into())
            ])
        );
        for short in [
            &b"\x02o"[..],
            b"\xfc\x01",
            b"\xfe\xff\xff\xff\xff\xff\xff\xff\xff",
        ] {
            assert!(row(short).is_err());
        }
        assert_eq!(row(b"\x01\xff"), Err(Refusal("not_utf8")));
    }

    #[test]
    fn payloads_join_their_packets_within_the_limit() {
        let mut wire = Vec::new();
        wire.extend([0xFF, 0xFF, 0xFF, 0]);
        wire.extend(vec![7; PACKET_BYTES]);
        wire.extend([1, 0, 0, 1, 9]);
        let read = |limit| read_payload(&mut wire.as_slice(), &mut 0, limit);
        let payload = read(MAX_EVENT_BYTES).unwrap();
        assert_eq!(
            (payload.len(), payload.last()),
            (PACKET_BYTES + 1, Some(&9))
        );
        assert_eq!(read(PACKET_BYTES), Err(Refusal("oversize")));
        let out_of_order = [1, 0, 0, 5, 9];
        assert_eq!(
            read_payload(&mut out_of_order.as_slice(), &mut 0, 9),
            Err(Refusal("protocol_violation"))
        );
    }
}
