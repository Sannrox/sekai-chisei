//! MySQL transaction ids: one [`Gtid`], and the [`GtidSet`] that is a
//! MySQL position (`mysql.gtid_set`, ADR 0118).

use std::collections::BTreeMap;
use std::fmt;

use mysql_common::packets::{GnoInterval, Sid, Tag};
use mysql_common::uuid::Uuid;

/// Who numbered a transaction: a server's UUID and, since 8.3, a tag.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Source {
    uuid: Uuid,
    tag: Option<Tag<'static>>,
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.uuid)?;
        match &self.tag {
            Some(tag) => write!(formatter, ":{}", tag.as_str()),
            None => Ok(()),
        }
    }
}

/// One transaction's id, `uuid[:tag]:number`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gtid {
    source: Source,
    number: u64,
}

impl Gtid {
    /// `None` for the number 0, which no transaction carries.
    pub fn new(uuid: [u8; 16], tag: Option<Tag<'static>>, number: u64) -> Option<Self> {
        (number > 0 && number < u64::MAX).then(|| Self {
            source: Source {
                uuid: Uuid::from_bytes(uuid),
                tag,
            },
            number,
        })
    }
}

impl fmt::Display for Gtid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.source, self.number)
    }
}

/// The transactions a position holds. Its text is one the server reads:
/// `uuid[:tag]:1-5:7`, joined by commas, without spaces, sorted, so one
/// set has one text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GtidSet {
    /// Disjoint, ascending, non-adjacent `start..end` ranges.
    sources: BTreeMap<Source, Vec<(u64, u64)>>,
}

impl GtidSet {
    /// Parses the server's text form or this type's own.
    pub fn parse(text: &str) -> Option<Self> {
        let mut set = Self::default();
        for group in text.split(',').map(str::trim).filter(|g| !g.is_empty()) {
            let mut parts = group.split(':').map(str::trim);
            let mut source = Source {
                uuid: Uuid::try_parse(parts.next()?).ok()?,
                tag: None,
            };
            let mut numbered = false;
            for part in parts {
                if !part.starts_with(|first: char| first.is_ascii_digit()) {
                    source.tag = Some(Tag::new(part.to_ascii_lowercase()).ok()?);
                    numbered = false;
                    continue;
                }
                let (first, last) = part.split_once('-').unwrap_or((part, part));
                let (first, last): (u64, u64) = (first.parse().ok()?, last.parse().ok()?);
                if first == 0 || last < first || last == u64::MAX {
                    return None;
                }
                set.add(source.clone(), first, last + 1);
                numbered = true;
            }
            if !numbered {
                return None;
            }
        }
        Some(set)
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub fn insert(&mut self, gtid: &Gtid) {
        self.add(gtid.source.clone(), gtid.number, gtid.number + 1);
    }

    fn add(&mut self, source: Source, mut start: u64, mut end: u64) {
        let ranges = self.sources.entry(source).or_default();
        // The ranges that touch the new one merge into it.
        let from = ranges.partition_point(|range| range.1 < start);
        let to = ranges.partition_point(|range| range.0 <= end);
        if from < to {
            start = start.min(ranges[from].0);
            end = end.max(ranges[to - 1].1);
        }
        ranges.splice(from..to, [(start, end)]);
    }

    /// The set as the dump command carries it.
    pub(crate) fn sids(&self) -> Vec<Sid<'static>> {
        self.sources
            .iter()
            .map(|(source, ranges)| {
                let sid = Sid::new(source.uuid.into_bytes()).with_intervals(
                    ranges
                        .iter()
                        .map(|(start, end)| GnoInterval::new(*start, *end))
                        .collect(),
                );
                match &source.tag {
                    Some(tag) => sid.with_tag(tag.clone()),
                    None => sid,
                }
            })
            .collect()
    }
}

impl fmt::Display for GtidSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, (source, ranges)) in self.sources.iter().enumerate() {
            if at > 0 {
                formatter.write_str(",")?;
            }
            write!(formatter, "{source}")?;
            for (start, end) in ranges {
                write!(formatter, ":{start}")?;
                if end - start > 1 {
                    write!(formatter, "-{}", end - 1)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "3e11fa47-71ca-11e1-9e33-c80aa9429562";
    const B: &str = "4e11fa47-71ca-11e1-9e33-c80aa9429562";

    fn set(text: &str) -> GtidSet {
        GtidSet::parse(text).unwrap()
    }

    #[test]
    fn one_set_has_one_text_whatever_form_the_server_wrote() {
        let written = format!("{B}:7, \n{A}:1-3:5:blue:4-6");
        let text = format!("{A}:1-3:5,{A}:blue:4-6,{B}:7");
        assert_eq!(set(&written).to_string(), text);
        assert_eq!(set(&text), set(&written));
        assert!(set("").is_empty());
        for malformed in [
            "x",
            A,
            &format!("{A}:"),
            &format!("{A}:0"),
            &format!("{A}:3-2"),
            &format!("{A}:blue"),
        ] {
            assert_eq!(GtidSet::parse(malformed), None, "{malformed}");
        }
    }

    /// Inserting numbers in any order gives the set a membership list
    /// gives.
    #[test]
    fn inserts_merge_like_a_membership_list() {
        let uuid = Uuid::try_parse(A).unwrap().into_bytes();
        let mut state = 7u64;
        for _ in 0..200 {
            let (mut merged, mut members) = (GtidSet::default(), std::collections::BTreeSet::new());
            for _ in 0..30 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let number = (state >> 33) % 40 + 1;
                merged.insert(&Gtid::new(uuid, None, number).unwrap());
                members.insert(number);
            }
            let list = members.iter().map(|n| format!(":{n}")).collect::<String>();
            assert_eq!(merged, set(&format!("{A}{list}")));
            let ranges = &merged.sources.values().next().unwrap();
            assert!(ranges.windows(2).all(|pair| pair[0].1 < pair[1].0));
            let held: u64 = ranges.iter().map(|(start, end)| end - start).sum();
            assert_eq!(held, members.len() as u64);
        }
    }
}
