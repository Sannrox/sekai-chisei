//! The binary log reader against a log a real server wrote, whole and
//! damaged. `fixtures/items.binlog.hex` holds its events, one a line, for
//! `shop.items`: an insert of two rows, a compressed update that moves a
//! key, a delete, and an `ALTER TABLE`.

use sekai_change_capture::binlog::Reader;
use sekai_change_capture::gtid::GtidSet;
use sekai_change_capture::link::Refusal;
use sekai_change_capture::output::Line;
use sekai_change_capture::replication::RowOp;

const LOG: &str = include_str!("fixtures/items.binlog.hex");

fn events() -> Vec<Vec<u8>> {
    let byte = |line: &str, at| u8::from_str_radix(&line[at..at + 2], 16).unwrap();
    LOG.lines()
        .map(|line| {
            (0..line.len())
                .step_by(2)
                .map(|at| byte(line, at))
                .collect()
        })
        .collect()
}

fn read(events: &[Vec<u8>]) -> (Vec<Line<String>>, Result<(), Refusal>) {
    let mut reader = Reader::new("shop", "items", GtidSet::default());
    let mut lines = Vec::new();
    let end = events.iter().try_for_each(|event| {
        reader.read(event, &mut |line| {
            lines.push(line);
            Ok(())
        })
    });
    (lines, end)
}

#[test]
fn a_logged_transaction_becomes_its_changes_and_a_commit() {
    let (lines, end) = read(&events());
    assert_eq!(end, Err(Refusal("schema_changed")));
    let mut seen = Vec::new();
    for line in &lines {
        seen.push(match line {
            Line::Change { op, index, key, .. } => {
                format!("{op:?} {index} {}", key["id"].as_deref().unwrap())
            }
            Line::Commit { .. } => "commit".to_owned(),
            other => panic!("{other:?}"),
        });
    }
    assert_eq!(
        seen,
        [
            "Insert 0 1",
            "Insert 1 2",
            "commit",
            "Update 0 2",
            "commit",
            "Delete 0 1",
            "commit"
        ]
    );
    let Line::Change {
        op: RowOp::Insert,
        row,
        ..
    } = &lines[0]
    else {
        panic!("{:?}", lines[0]);
    };
    for (column, value) in [
        ("name", "a"),
        ("price", "1.50"),
        ("at", "2024-01-02 03:04:05.678"),
        ("late", "-00:00:00.10"),
        ("kind", "b"),
        ("tags", "x,y"),
        ("flags", "257"),
        ("raw", "0x00ff"),
        ("doc", r#"{"a":[1,"b",null,2.5,true]}"#),
    ] {
        assert_eq!(row[column].as_deref(), Some(value), "{column}");
    }
}

/// Whatever the bytes say, the reader answers with lines or a refusal: it
/// never panics, and never writes more commits than the log has.
#[test]
fn a_damaged_log_is_read_or_refused() {
    let whole = events();
    for at in 0..whole.len() {
        let check = |event: Vec<u8>| {
            let mut events = whole.clone();
            events[at] = event;
            let (lines, _) = read(&events);
            let commits = lines
                .iter()
                .filter(|line| matches!(line, Line::Commit { .. }));
            assert!(commits.count() <= 3);
        };
        for byte in 0..whole[at].len() {
            for flip in [0x01, 0x10, 0x80, 0xFF] {
                let mut event = whole[at].clone();
                event[byte] ^= flip;
                check(event);
            }
        }
        for len in 0..whole[at].len() {
            let mut event = whole[at][..len].to_vec();
            check(event.clone());
            // Cut short, with a header that agrees.
            if let Some(declared) = event.get_mut(9..13) {
                declared.copy_from_slice(&(len as u32).to_le_bytes());
                check(event);
            }
        }
    }
}
