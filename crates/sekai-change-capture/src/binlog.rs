//! Reads a MySQL binary log stream into ordered [`Line`]s for one table, as
//! a pure state machine over the events the session receives (ADR 0170).
//!
//! The log orders whole transactions by commit, each opened by its GTID.
//! [`Reader::read`] writes a `change` for every row of the table, numbered
//! inside its transaction, and a `commit` for a transaction that had one;
//! a transaction without one only moves [`Reader::executed`]. A reader that
//! stops inside a transaction resumes at that transaction's start.
//!
//! Fail closed, by name: an anonymous transaction, a row image that is not
//! full, a statement logged in place of its rows, and a statement that
//! changes the table's shape or empties it. Every input is untrusted: an
//! event over [`MAX_EVENT_BYTES`], one whose length does not match its
//! header, or one the event decoder gives up on is `malformed`.

use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};

use mysql_common::binlog::EventStreamReader;
use mysql_common::binlog::consts::{BinlogVersion, EventType};
use mysql_common::binlog::events::{
    Event, EventData, GtidEvent, QueryEvent, RowsEventData, TransactionPayloadEvent,
};

use crate::gtid::{Gtid, GtidSet};
use crate::link::Refusal;
use crate::output::Line;
use crate::replication::RowOp;
use crate::row::{Values, columns, image, key};

/// The largest event the reader takes, compressed or not.
pub const MAX_EVENT_BYTES: usize = 64 * 1024 * 1024;

const HEADER_BYTES: usize = 19;

/// Set on an event a reader that does not know it may skip.
const IGNORABLE: u16 = 0x80;

/// The table id of a rows event that only ends a statement.
const NO_TABLE: u64 = 0x00FF_FFFF;

/// Where lines go; an error stops the read.
type Sink<'a> = dyn FnMut(Line<String>) -> Result<(), Refusal> + 'a;

/// The stream's state between events.
pub struct Reader {
    events: EventStreamReader,
    database: String,
    table: String,
    executed: GtidSet,
    open: Option<Open>,
    last: Option<Gtid>,
    first_seen: Option<u32>,
    commits: u32,
}

/// The transaction being read.
struct Open {
    gtid: Gtid,
    /// Whether its `BEGIN` arrived.
    begun: bool,
    /// Whether it is an XA branch, whose rows a later transaction, which
    /// does not carry them, can still take back.
    xa: bool,
    /// The changes written so far.
    changes: u32,
}

impl Reader {
    /// Reads `database`.`table`, both as the server spells them, from the
    /// transactions after `executed`.
    pub fn new(database: &str, table: &str, executed: GtidSet) -> Self {
        Self {
            events: EventStreamReader::new(BinlogVersion::Version4),
            database: database.to_owned(),
            table: table.to_owned(),
            executed,
            open: None,
            last: None,
            first_seen: None,
            commits: 0,
        }
    }

    /// Every transaction read whole, on top of the starting set.
    pub fn executed(&self) -> &GtidSet {
        &self.executed
    }

    /// The last transaction read whole.
    pub fn last(&self) -> Option<&Gtid> {
        self.last.as_ref()
    }

    /// When the first transaction read was logged, in Unix seconds.
    pub fn first_seen(&self) -> Option<u32> {
        self.first_seen
    }

    /// How many transactions changed the table.
    pub fn commits(&self) -> u32 {
        self.commits
    }

    /// Whether the stream is between transactions.
    pub fn between(&self) -> bool {
        self.open.is_none()
    }

    /// Whether changes were written whose commit was not.
    pub fn unfinished(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.changes > 0)
    }

    /// Reads one event, writing the lines it makes. The state after an
    /// error is not used again.
    pub fn read(&mut self, event: &[u8], sink: &mut Sink<'_>) -> Result<(), Refusal> {
        // The event decoder indexes into what the server sent, and panics
        // on an event cut short.
        catch_unwind(AssertUnwindSafe(|| {
            whole(event)?;
            let read = self.events.read(event);
            let event = read.ok().flatten().ok_or(Refusal("malformed"))?;
            self.event(&event, sink)
        }))
        .unwrap_or(Err(Refusal("malformed")))
    }

    fn event(&mut self, event: &Event, sink: &mut Sink<'_>) -> Result<(), Refusal> {
        use EventType::*;
        let header = event.header();
        let Ok(kind) = header.event_type() else {
            return if header.flags_raw() & IGNORABLE != 0 {
                Ok(())
            } else {
                Err(Refusal("event_unsupported"))
            };
        };
        match kind {
            FORMAT_DESCRIPTION_EVENT
            | ROTATE_EVENT
            | PREVIOUS_GTIDS_EVENT
            | HEARTBEAT_EVENT
            | STOP_EVENT
            | TABLE_MAP_EVENT
            | ROWS_QUERY_EVENT
            | IGNORABLE_EVENT
            | TRANSACTION_CONTEXT_EVENT
            | VIEW_CHANGE_EVENT => Ok(()),
            GTID_EVENT | GTID_TAGGED_LOG_EVENT => {
                let id: GtidEvent = event.read_event().map_err(|_| Refusal("malformed"))?;
                if self.open.is_some() {
                    return Err(Refusal("out_of_transaction"));
                }
                self.first_seen.get_or_insert(header.timestamp());
                self.open = Some(Open {
                    gtid: Gtid::new(id.sid(), id.tag().cloned(), id.gno())
                        .ok_or(Refusal("malformed"))?,
                    begun: false,
                    xa: false,
                    changes: 0,
                });
                Ok(())
            }
            ANONYMOUS_GTID_EVENT => Err(Refusal("gtid_mode_not_on")),
            QUERY_EVENT => {
                let query: QueryEvent<'_> = event.read_event().map_err(|_| Refusal("malformed"))?;
                self.query(&query.query(), &query.schema(), sink)
            }
            XID_EVENT | XA_PREPARE_LOG_EVENT => self.commit(sink),
            TRANSACTION_PAYLOAD_EVENT => {
                let payload: TransactionPayloadEvent<'_> =
                    event.read_event().map_err(|_| Refusal("malformed"))?;
                self.payload(&payload, sink)
            }
            WRITE_ROWS_EVENT
            | UPDATE_ROWS_EVENT
            | DELETE_ROWS_EVENT
            | WRITE_ROWS_EVENT_V1
            | UPDATE_ROWS_EVENT_V1
            | DELETE_ROWS_EVENT_V1
            | PARTIAL_UPDATE_ROWS_EVENT => {
                match event.read_data().map_err(|_| Refusal("malformed"))? {
                    Some(EventData::RowsEvent(rows)) => self.rows(&rows, sink),
                    _ => Err(Refusal("malformed")),
                }
            }
            INTVAR_EVENT
            | RAND_EVENT
            | USER_VAR_EVENT
            | BEGIN_LOAD_QUERY_EVENT
            | EXECUTE_LOAD_QUERY_EVENT
            | APPEND_BLOCK_EVENT
            | DELETE_FILE_EVENT => Err(Refusal("binlog_format_not_row")),
            // Among them an incident: the server says its log has a gap.
            INCIDENT_EVENT => Err(Refusal("log_incident")),
            _ => Err(Refusal("event_unsupported")),
        }
    }

    /// The events of a compressed transaction, one at a time.
    fn payload(
        &mut self,
        payload: &TransactionPayloadEvent<'_>,
        sink: &mut Sink<'_>,
    ) -> Result<(), Refusal> {
        let malformed = Refusal("malformed");
        let mut reader = payload.decompressed().map_err(|_| malformed)?;
        while reader.has_data_left().map_err(|_| malformed)? {
            let mut bytes = vec![0; HEADER_BYTES];
            reader.read_exact(&mut bytes).map_err(|_| malformed)?;
            let rest = declared_len(&bytes)? - HEADER_BYTES;
            let read = (&mut reader).take(rest as u64).read_to_end(&mut bytes);
            if read.ok() != Some(rest) {
                return Err(malformed);
            }
            let event = self.events.read_decompressed(bytes.as_slice());
            self.event(&event.ok().flatten().ok_or(malformed)?, sink)?;
        }
        Ok(())
    }

    fn query(&mut self, query: &str, schema: &str, sink: &mut Sink<'_>) -> Result<(), Refusal> {
        let Some(open) = &mut self.open else {
            return Err(Refusal("out_of_transaction"));
        };
        let tokens = tokens(query);
        match statement(&tokens) {
            Statement::Begin => {
                open.begun = true;
                open.xa = tokens[0].is("XA");
                return Ok(());
            }
            Statement::Commit => return self.commit(sink),
            // Rows already written cannot be taken back.
            Statement::Rollback if open.changes > 0 => return Err(Refusal("rollback_unsupported")),
            Statement::Rollback => return self.commit(sink),
            Statement::RollbackTo if open.changes > 0 => {
                return Err(Refusal("rollback_unsupported"));
            }
            Statement::RollbackTo | Statement::Within => return Ok(()),
            // Such as a managed server's heartbeat.
            Statement::Dml if system_write(&tokens, schema) => {}
            Statement::Dml => return Err(Refusal("binlog_format_not_row")),
            Statement::Other => {}
        }
        if changes_table(&tokens, schema, &self.database, &self.table) {
            return Err(Refusal("schema_changed"));
        }
        // Outside BEGIN the statement is the whole transaction.
        if open.begun {
            Ok(())
        } else {
            self.commit(sink)
        }
    }

    fn commit(&mut self, sink: &mut Sink<'_>) -> Result<(), Refusal> {
        let open = self.open.take().ok_or(Refusal("out_of_transaction"))?;
        self.executed.insert(&open.gtid);
        if open.changes > 0 {
            self.commits += 1;
            sink(Line::Commit {
                commit_lsn: open.gtid.to_string(),
                end_lsn: self.executed.to_string(),
            })?;
        }
        self.last = Some(open.gtid);
        Ok(())
    }

    fn rows(&mut self, rows: &RowsEventData<'_>, sink: &mut Sink<'_>) -> Result<(), Refusal> {
        let Some(map) = self.events.get_tme(rows.table_id()) else {
            return if rows.table_id() == NO_TABLE {
                Ok(())
            } else {
                Err(Refusal("unknown_relation"))
            };
        };
        if map.database_name_raw() != self.database.as_bytes()
            || map.table_name_raw() != self.table.as_bytes()
        {
            return Ok(());
        }
        let Some(open) = &mut self.open else {
            return Err(Refusal("out_of_transaction"));
        };
        // Before a row is written: a page can end inside a transaction.
        if open.xa {
            return Err(Refusal("xa_unsupported"));
        }
        let op = match rows {
            RowsEventData::WriteRowsEvent(_) | RowsEventData::WriteRowsEventV1(_) => RowOp::Insert,
            RowsEventData::UpdateRowsEvent(_) | RowsEventData::UpdateRowsEventV1(_) => {
                RowOp::Update
            }
            RowsEventData::DeleteRowsEvent(_) | RowsEventData::DeleteRowsEventV1(_) => {
                RowOp::Delete
            }
            RowsEventData::PartialUpdateRowsEvent(_) => {
                return Err(Refusal("binlog_row_value_options_not_empty"));
            }
        };
        let columns = columns(map)?;
        let before = rows.columns_before_image().map(|image| image.count_ones());
        let after = rows.columns_after_image().map(|image| image.count_ones());
        if [before, after]
            .into_iter()
            .flatten()
            .any(|sent| sent != columns.len())
        {
            return Err(Refusal("binlog_row_image_not_full"));
        }
        let relation = format!("{}.{}", self.database, self.table);
        let mut data = rows.rows_data();
        while !data.is_empty() {
            let first = image(&mut data, &columns)?;
            // An update's image from before the change, whose key the row
            // had until then.
            let (key, row) = match op {
                RowOp::Insert => (key(&first, &columns), first),
                RowOp::Update => (key(&first, &columns), image(&mut data, &columns)?),
                RowOp::Delete => (key(&first, &columns), Values::new()),
            };
            sink(Line::Change {
                commit_lsn: open.gtid.to_string(),
                index: open.changes,
                relation: relation.clone(),
                op,
                key,
                row,
                unchanged: Vec::new(),
            })?;
            open.changes = open.changes.checked_add(1).ok_or(Refusal("oversize"))?;
        }
        Ok(())
    }
}

/// Refuses an event whose header does not declare exactly its bytes.
fn whole(event: &[u8]) -> Result<(), Refusal> {
    if declared_len(event)? == event.len() {
        Ok(())
    } else {
        Err(Refusal("malformed"))
    }
}

/// The length an event's header declares, header included.
fn declared_len(event: &[u8]) -> Result<usize, Refusal> {
    let size = event
        .get(9..13)
        .and_then(|size| size.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(Refusal("malformed"))? as usize;
    match size {
        ..HEADER_BYTES => Err(Refusal("malformed")),
        HEADER_BYTES..=MAX_EVENT_BYTES => Ok(size),
        _ => Err(Refusal("oversize")),
    }
}

/// A piece of a logged statement, enough to find the names it changes.
#[derive(Debug, PartialEq)]
enum Token {
    /// A bare word or number.
    Word(String),
    /// A quoted name.
    Quoted(String),
    Mark(char),
}

impl Token {
    fn is(&self, word: &str) -> bool {
        matches!(self, Self::Word(found) if found.eq_ignore_ascii_case(word))
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Word(name) | Self::Quoted(name) => Some(name),
            Self::Mark(_) => None,
        }
    }
}

/// Splits a statement, without its comments and strings. The body of an
/// executable comment (`/*! ... */`) is part of the statement.
fn tokens(query: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut rest = query;
    while let Some(first) = rest.chars().next() {
        if let Some(body) = rest.strip_prefix("/*!") {
            rest = body.trim_start_matches(|digit: char| digit.is_ascii_digit());
        } else if let Some(end) = rest.strip_prefix("*/") {
            rest = end;
        } else if let Some(body) = rest.strip_prefix("/*") {
            rest = body.split_once("*/").map_or("", |(_, after)| after);
        } else if first == '#' || rest.starts_with("-- ") {
            rest = rest.split_once('\n').map_or("", |(_, after)| after);
        } else if matches!(first, '`' | '"' | '\'') {
            let mut name = String::new();
            let mut chars = rest[1..].char_indices().peekable();
            let mut end = rest.len();
            while let Some((at, char)) = chars.next() {
                if char == '\\' && first != '`' {
                    chars.next();
                } else if char != first || chars.next_if(|(_, next)| *next == first).is_some() {
                    name.push(char);
                } else {
                    end = 1 + at + 1;
                    break;
                }
            }
            if first != '\'' {
                tokens.push(Token::Quoted(name));
            }
            rest = &rest[end..];
        } else if first.is_whitespace() {
            rest = &rest[first.len_utf8()..];
        } else {
            let word = |char: char| char.is_alphanumeric() || matches!(char, '_' | '$');
            let len = rest.find(|char| !word(char)).unwrap_or(rest.len());
            if len == 0 {
                tokens.push(Token::Mark(first));
                rest = &rest[first.len_utf8()..];
            } else {
                tokens.push(Token::Word(rest[..len].to_owned()));
                rest = &rest[len..];
            }
        }
    }
    tokens
}

/// What a logged statement does to the transaction it is in.
enum Statement {
    Begin,
    Commit,
    Rollback,
    RollbackTo,
    /// A savepoint, or the end of an XA branch.
    Within,
    /// Changes rows, so the log should carry them instead.
    Dml,
    Other,
}

fn statement(tokens: &[Token]) -> Statement {
    let is = |at: usize, word: &str| tokens.get(at).is_some_and(|token: &Token| token.is(word));
    let first = |words: &[&str]| words.iter().any(|word| is(0, word));
    match () {
        _ if is(0, "BEGIN") || is(0, "XA") && (is(1, "START") || is(1, "BEGIN")) => {
            Statement::Begin
        }
        _ if is(0, "COMMIT") => Statement::Commit,
        _ if is(0, "ROLLBACK") && (is(1, "TO") || is(1, "WORK") && is(2, "TO")) => {
            Statement::RollbackTo
        }
        _ if is(0, "ROLLBACK") => Statement::Rollback,
        _ if first(&["SAVEPOINT", "RELEASE"]) || is(0, "XA") && is(1, "END") => Statement::Within,
        _ if first(&[
            "INSERT", "UPDATE", "DELETE", "REPLACE", "LOAD", "CALL", "WITH", "SELECT", "DO",
        ]) =>
        {
            Statement::Dml
        }
        _ => Statement::Other,
    }
}

/// Whether a statement writes one table of the `mysql` schema, where no
/// trigger can carry the write to another table. For a table elsewhere
/// the log does not tell what else its statement changed.
fn system_write(tokens: &[Token], schema: &str) -> bool {
    let Some((verb, rest)) = tokens.split_first() else {
        return false;
    };
    let skip = rest.iter().take_while(|token| {
        [
            "LOW_PRIORITY",
            "DELAYED",
            "HIGH_PRIORITY",
            "QUICK",
            "IGNORE",
            "INTO",
            "FROM",
        ]
        .iter()
        .any(|word| token.is(word))
    });
    let target = &rest[skip.count()..];
    let (schema, after) = match target {
        [schema, Token::Mark('.'), _, after @ ..] => (schema.name().unwrap_or_default(), after),
        [_, after @ ..] => (schema, after),
        [] => return false,
    };
    let one_table = if verb.is("INSERT") || verb.is("REPLACE") {
        true
    } else if verb.is("UPDATE") {
        after.first().is_some_and(|token| token.is("SET"))
    } else {
        verb.is("DELETE")
            && rest.iter().any(|token| token.is("FROM"))
            && after.first().is_none_or(|token| token.is("WHERE"))
    };
    // Another qualified name could be a function that writes.
    schema.eq_ignore_ascii_case("mysql") && one_table && !after.contains(&Token::Mark('.'))
}

/// Whether a statement changes the shape of `database`.`table`, empties
/// it, or moves it. A new index does not.
fn changes_table(tokens: &[Token], schema: &str, database: &str, table: &str) -> bool {
    let Some((verb, rest)) = tokens.split_first() else {
        return false;
    };
    // The name at `at`, qualified or in the statement's own schema.
    let named = |names: &[Token], at: usize| {
        let name = |at: usize| names.get(at).and_then(Token::name);
        let (qualifier, name) = match names.get(at + 1) {
            Some(Token::Mark('.')) => (name(at).unwrap_or_default(), name(at + 2)),
            _ => (schema, name(at)),
        };
        // Servers differ in whether case tells names apart.
        qualifier.eq_ignore_ascii_case(database)
            && name.is_some_and(|name| name.eq_ignore_ascii_case(table))
    };
    let any = |names: &[Token]| {
        (0..names.len())
            .any(|at| (at == 0 || names[at - 1] != Token::Mark('.')) && named(names, at))
    };
    let after = |words: &[&str]| {
        let skip = rest
            .iter()
            .take_while(|token| words.iter().any(|word| token.is(word)))
            .count();
        &rest[skip..]
    };
    let is_table = rest
        .first()
        .is_some_and(|token| token.is("TABLE") || token.is("TABLES"));
    if verb.is("TRUNCATE") || (verb.is("DROP") || verb.is("RENAME")) && is_table {
        any(rest)
    } else if (verb.is("ALTER") || verb.is("CREATE")) && is_table {
        // `EXCHANGE PARTITION ... WITH TABLE` swaps the rows of both.
        let exchanged = rest
            .windows(2)
            .position(|pair| pair[0].is("WITH") && pair[1].is("TABLE"));
        named(after(&["TABLE", "IF", "NOT", "EXISTS"]), 0)
            || exchanged.is_some_and(|at| named(rest, at + 2))
    } else if verb.is("DROP")
        && rest
            .first()
            .is_some_and(|t| t.is("DATABASE") || t.is("SCHEMA"))
    {
        after(&["DATABASE", "SCHEMA", "IF", "EXISTS"])
            .first()
            .and_then(Token::name)
            .is_some_and(|name| name.eq_ignore_ascii_case(database))
    } else {
        // An index can take the primary key with it.
        verb.is("DROP")
            && rest.first().is_some_and(|token| token.is("INDEX"))
            && rest.get(1).and_then(Token::name) == Some("PRIMARY")
            && any(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_statement_that_changes_the_table_counts() {
        let changes = |query: &str| changes_table(&tokens(query), "shop", "shop", "items");
        for query in [
            "ALTER TABLE items ADD COLUMN x INT",
            "/* a */ alter table `shop`.`Items` drop column x",
            "ALTER TABLE shop . items ENGINE=InnoDB",
            "DROP TABLE IF EXISTS `other`,`items` /* generated by server */",
            "RENAME TABLE items TO old, new TO items",
            "TRUNCATE items",
            "TRUNCATE TABLE `items`",
            "CREATE TABLE IF NOT EXISTS items (id INT)",
            "DROP DATABASE IF EXISTS `shop`",
            "DROP INDEX `PRIMARY` ON items",
            "ALTER TABLE parts EXCHANGE PARTITION p0 WITH TABLE items",
        ] {
            assert!(changes(query), "{query}");
        }
        for query in [
            "ALTER TABLE other.items ADD COLUMN x INT",
            "ALTER TABLE parts EXCHANGE PARTITION items WITH TABLE other",
            "ALTER TABLE orders ADD COLUMN items INT COMMENT 'items'",
            "CREATE TABLE lines (item INT, FOREIGN KEY (item) REFERENCES items (id))",
            "CREATE INDEX by_name ON items (name)",
            "CREATE TRIGGER t AFTER INSERT ON items FOR EACH ROW SET @x = 1",
            "CREATE VIEW v AS SELECT * FROM items",
            "DROP TEMPORARY TABLE items",
            "DROP DATABASE items",
            "ANALYZE TABLE items",
            "GRANT SELECT ON items TO x",
            "",
        ] {
            assert!(!changes(query), "{query}");
        }
    }

    #[test]
    fn only_a_write_to_one_system_table_may_be_logged_as_a_statement() {
        let system = |query: &str, schema: &str| system_write(&tokens(query), schema);
        for query in [
            "INSERT INTO mysql.beat (id, at) VALUES (1, 2) ON DUPLICATE KEY UPDATE at = 2",
            "REPLACE `mysql`.`beat` VALUES (1, NOW())",
            "UPDATE mysql.beat SET at = 3 WHERE id = 1",
            "DELETE FROM mysql.beat WHERE id = 1",
            "DELETE FROM mysql.beat",
        ] {
            assert!(system(query, "shop"), "{query}");
        }
        assert!(system("INSERT INTO beat VALUES (1)", "mysql"));
        for query in [
            "INSERT INTO beat VALUES (1)",
            "INSERT INTO other.beat VALUES (1)",
            "INSERT INTO mysql.beat SELECT shop.f()",
            "UPDATE mysql.beat, items SET n = 1",
            "DELETE mysql.beat, items FROM mysql.beat JOIN items",
            "DELETE FROM mysql.beat, items USING beat JOIN items",
            "CALL mysql.p()",
            "INSERT",
        ] {
            assert!(!system(query, "shop"), "{query}");
        }
    }

    #[test]
    fn an_event_must_be_as_long_as_its_header_says() {
        let mut event = vec![0; HEADER_BYTES];
        event[9] = HEADER_BYTES as u8;
        assert_eq!(whole(&event), Ok(()));
        event.push(0);
        assert_eq!(whole(&event), Err(Refusal("malformed")));
        event[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(whole(&event), Err(Refusal("oversize")));
        event[9..13].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(whole(&event), Err(Refusal("malformed")));
        assert_eq!(whole(&[]), Err(Refusal("malformed")));
    }
}
