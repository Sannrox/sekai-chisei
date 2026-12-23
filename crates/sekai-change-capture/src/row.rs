//! Decodes the row images of a MySQL binary log into text, as a query
//! returns each value.
//!
//! The values are decoded here and not by the event library, whose row
//! decoder misreads some (a negative time with decimals, the lowest
//! MEDIUMINT) without an error.

use std::collections::BTreeMap;

use mysql_common::binlog::decimal::Decimal;
use mysql_common::binlog::events::{OptionalMetaExtractor, OptionalMetadataField, TableMapEvent};
use mysql_common::binlog::jsonb::{self, JsonContainer, JsonDom, JsonNumber, JsonScalar};
use mysql_common::constants::ColumnType;
use mysql_common::io::ParseBuf;
use mysql_common::proto::MyDeserialize;

use crate::link::Refusal;

/// The collation id of binary strings.
const BINARY: u16 = 63;

const MALFORMED: Refusal = Refusal("malformed");

/// Column name to text value, `None` for a null.
pub type Values = BTreeMap<String, Option<String>>;

/// One column as the table map describes it.
pub struct Column {
    name: String,
    key: bool,
    kind: Kind,
}

/// How a column's logged bytes become the text a query returns. A `head`
/// is how many bytes a value's length takes in front of it.
#[derive(Debug, Clone, PartialEq)]
enum Kind {
    Int {
        bytes: usize,
        unsigned: bool,
    },
    Float,
    Double,
    Decimal {
        precision: usize,
        scale: usize,
    },
    Year,
    Date,
    /// With this many decimals, as the two below.
    Time(u8),
    DateTime(u8),
    Timestamp(u8),
    Text {
        head: usize,
    },
    /// A fixed-length column gets back the zeros the log strips.
    Bytes {
        head: usize,
        pad: usize,
    },
    Bits {
        bytes: usize,
    },
    Enum {
        bytes: usize,
        names: Vec<String>,
    },
    Set {
        bytes: usize,
        names: Vec<String>,
    },
    Json {
        head: usize,
    },
}

/// The table's columns in log order, refused unless the map names them all
/// and marks a primary key.
pub fn columns(map: &TableMapEvent<'_>) -> Result<Vec<Column>, Refusal> {
    let not_full = Refusal("binlog_row_metadata_not_full");
    let metadata = OptionalMetaExtractor::new(map.iter_optional_meta()).map_err(|_| MALFORMED)?;
    let mut names = metadata.iter_column_name();
    let mut charsets = metadata.iter_charset();
    let mut unsigned = metadata.iter_signedness();
    let mut keys = metadata.iter_primary_key();
    let (mut enums, mut sets) = (Vec::new(), Vec::new());
    for field in map.iter_optional_meta() {
        match field.map_err(|_| MALFORMED)? {
            OptionalMetadataField::EnumStrValue(all) => {
                for column in all.iter_values() {
                    let column = column.map_err(|_| MALFORMED)?;
                    enums.push(texts(
                        column.values().iter().map(|value| value.value_raw()),
                    )?);
                }
            }
            OptionalMetadataField::SetStrValue(all) => {
                for column in all.iter_values() {
                    let column = column.map_err(|_| MALFORMED)?;
                    sets.push(texts(
                        column.values().iter().map(|value| value.value_raw()),
                    )?);
                }
            }
            _ => {}
        }
    }
    let (mut enums, mut sets) = (enums.into_iter(), sets.into_iter());
    let mut columns = Vec::new();
    for at in 0..usize::try_from(map.columns_count()).map_err(|_| MALFORMED)? {
        use ColumnType::*;
        let column_type = map
            .get_column_type(at)
            .ok()
            .flatten()
            .ok_or(Refusal("column_type_unsupported"))?;
        let meta = map.get_column_metadata(at).unwrap_or_default();
        let meta = [0, 1].map(|at| meta.get(at).copied().unwrap_or_default());
        let [first, second] = meta.map(usize::from);
        // Both lists skip the columns they do not describe.
        let unsigned = if column_type.is_numeric_type() {
            unsigned.next().ok_or(not_full)?
        } else {
            false
        };
        let binary = column_type.is_character_type()
            && charsets
                .next()
                .transpose()
                .map_err(|_| MALFORMED)?
                .ok_or(not_full)?
                == BINARY;
        let int = |bytes| Kind::Int { bytes, unsigned };
        let string = |head, pad| {
            if binary {
                Kind::Bytes { head, pad }
            } else {
                Kind::Text { head }
            }
        };
        let kind = match column_type {
            MYSQL_TYPE_TINY => int(1),
            MYSQL_TYPE_SHORT => int(2),
            MYSQL_TYPE_INT24 => int(3),
            MYSQL_TYPE_LONG => int(4),
            MYSQL_TYPE_LONGLONG => int(8),
            MYSQL_TYPE_FLOAT => Kind::Float,
            MYSQL_TYPE_DOUBLE => Kind::Double,
            MYSQL_TYPE_NEWDECIMAL => Kind::Decimal {
                precision: first,
                scale: second,
            },
            MYSQL_TYPE_YEAR => Kind::Year,
            MYSQL_TYPE_NEWDATE => Kind::Date,
            MYSQL_TYPE_TIME2 => Kind::Time(meta[0]),
            MYSQL_TYPE_DATETIME2 => Kind::DateTime(meta[0]),
            MYSQL_TYPE_TIMESTAMP2 => Kind::Timestamp(meta[0]),
            MYSQL_TYPE_VARCHAR => string(1 + usize::from(second > 0), 0),
            // The type byte carries the length's two highest bits, flipped.
            MYSQL_TYPE_STRING => {
                let long = !first & 0x30 != 0;
                string(1 + usize::from(long), second)
            }
            MYSQL_TYPE_BLOB => string(first, 0),
            MYSQL_TYPE_GEOMETRY | MYSQL_TYPE_VECTOR => Kind::Bytes {
                head: first,
                pad: 0,
            },
            MYSQL_TYPE_JSON => Kind::Json { head: first },
            MYSQL_TYPE_BIT => Kind::Bits {
                bytes: (second * 8 + first).div_ceil(8),
            },
            MYSQL_TYPE_ENUM => Kind::Enum {
                bytes: second,
                names: enums.next().ok_or(not_full)?,
            },
            MYSQL_TYPE_SET => Kind::Set {
                bytes: second,
                names: sets.next().ok_or(not_full)?,
            },
            _ => return Err(Refusal("column_type_unsupported")),
        };
        let key = keys
            .next_if(|next| next.as_ref().is_ok_and(|key| *key == at as u64))
            .is_some();
        let name = names.next().ok_or(not_full)?.map_err(|_| MALFORMED)?;
        columns.push(Column {
            name: text(name.name_raw())?,
            key,
            kind,
        });
    }
    if !columns.iter().any(|column| column.key) {
        return Err(Refusal("primary_key_missing"));
    }
    Ok(columns)
}

fn texts<'a>(values: impl Iterator<Item = &'a [u8]>) -> Result<Vec<String>, Refusal> {
    values.map(text).collect()
}

fn text(bytes: &[u8]) -> Result<String, Refusal> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Refusal("not_utf8"))
}

/// Takes one full row image off the front of `data`.
pub fn image(data: &mut &[u8], columns: &[Column]) -> Result<Values, Refusal> {
    let nulls = take(data, columns.len().div_ceil(8))?;
    columns
        .iter()
        .enumerate()
        .map(|(at, column)| {
            let null = nulls[at / 8] >> (at % 8) & 1 == 1;
            let value = if null {
                None
            } else {
                Some(column.kind.take(data)?)
            };
            Ok((column.name.clone(), value))
        })
        .collect()
}

/// The primary key's part of a row.
pub fn key(row: &Values, columns: &[Column]) -> Values {
    columns
        .iter()
        .filter(|column| column.key)
        .map(|column| {
            (
                column.name.clone(),
                row.get(&column.name).cloned().flatten(),
            )
        })
        .collect()
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8], Refusal> {
    let (taken, rest) = data.split_at_checked(len).ok_or(MALFORMED)?;
    *data = rest;
    Ok(taken)
}

/// An unsigned number of at most eight bytes, the lowest first.
fn little(data: &mut &[u8], len: usize) -> Result<u64, Refusal> {
    let bytes = take(data, len.min(8))?;
    Ok(bytes
        .iter()
        .rev()
        .fold(0, |all, byte| all << 8 | u64::from(*byte)))
}

/// An unsigned number of at most eight bytes, the highest first.
fn big(data: &mut &[u8], len: usize) -> Result<u64, Refusal> {
    let bytes = take(data, len.min(8))?;
    Ok(bytes
        .iter()
        .fold(0, |all, byte| all << 8 | u64::from(*byte)))
}

/// Bytes behind their length.
fn sized<'a>(data: &mut &'a [u8], head: usize) -> Result<&'a [u8], Refusal> {
    let len = little(data, head)?;
    take(data, usize::try_from(len).map_err(|_| MALFORMED)?)
}

/// How many bytes a value's decimals take, two digits in each.
fn fraction_bytes(decimals: u8) -> usize {
    usize::from(decimals.min(6)).div_ceil(2)
}

/// `.` and `decimals` digits of a fraction logged in [`fraction_bytes`].
fn fraction(logged: u64, decimals: u8) -> String {
    if decimals == 0 {
        return String::new();
    }
    let digits = 2 * fraction_bytes(decimals);
    format!(".{logged:0digits$}")[..=usize::from(decimals.min(6))].to_owned()
}

/// Hours, minutes and seconds in their packed form.
fn clock(packed: u64) -> String {
    let (hour, minute, second) = (packed >> 12, packed >> 6 & 63, packed & 63);
    format!("{hour:02}:{minute:02}:{second:02}")
}

impl Kind {
    /// Takes one value off the front of `data`, as the text a query
    /// returns for it.
    fn take(&self, data: &mut &[u8]) -> Result<String, Refusal> {
        Ok(match self {
            Self::Int { bytes, unsigned } => {
                let number = little(data, *bytes)?;
                if *unsigned {
                    number.to_string()
                } else {
                    // Moves the sign to the top bit and back down with it.
                    let shift = 64 - 8 * *bytes;
                    ((number << shift) as i64 >> shift).to_string()
                }
            }
            Self::Float => f32::from_bits(little(data, 4)? as u32).to_string(),
            Self::Double => f64::from_bits(little(data, 8)?).to_string(),
            Self::Decimal { precision, scale } => {
                Decimal::read_bin(data, *precision, *scale, false)
                    .map_err(|_| MALFORMED)?
                    .to_string()
            }
            Self::Year => match little(data, 1)? {
                0 => "0000".to_owned(),
                year => (1900 + year).to_string(),
            },
            Self::Date => {
                let packed = little(data, 3)?;
                let (year, month, day) = (packed >> 9, packed >> 5 & 15, packed & 31);
                format!("{year:04}-{month:02}-{day:02}")
            }
            Self::Time(decimals) => {
                // One number with its fraction, offset to sort as bytes.
                let bytes = fraction_bytes(*decimals);
                let packed = big(data, 3 + bytes)? as i64 - (0x80_0000 << (8 * bytes));
                let sign = if packed < 0 { "-" } else { "" };
                let packed = packed.unsigned_abs();
                let part = packed & ((1 << (8 * bytes)) - 1);
                format!("{sign}{}", clock(packed >> (8 * bytes))) + &fraction(part, *decimals)
            }
            Self::DateTime(decimals) => {
                let packed = big(data, 5)? & 0x7F_FFFF_FFFF;
                let (date, time) = (packed >> 17, packed & 0x1_FFFF);
                let (months, day) = (date >> 5, date & 31);
                let (year, month) = (months / 13, months % 13);
                let part = big(data, fraction_bytes(*decimals))?;
                format!("{year:04}-{month:02}-{day:02} {}", clock(time))
                    + &fraction(part, *decimals)
            }
            Self::Timestamp(decimals) => {
                let seconds = big(data, 4)?;
                let part = big(data, fraction_bytes(*decimals))?;
                // The epoch itself is the zero timestamp.
                let at = if seconds == 0 {
                    "0000-00-00 00:00:00".to_owned()
                } else {
                    utc(seconds)
                };
                at + &fraction(part, *decimals)
            }
            Self::Text { head } => text(sized(data, *head)?)?,
            Self::Bytes { head, pad } => {
                let mut bytes = sized(data, *head)?.to_vec();
                bytes.resize(bytes.len().max(*pad), 0);
                hex(&bytes)
            }
            Self::Bits { bytes } => big(data, *bytes)?.to_string(),
            Self::Enum { bytes, names } => match little(data, *bytes)? {
                // The empty string an invalid value was stored as.
                0 => String::new(),
                at => usize::try_from(at - 1)
                    .ok()
                    .and_then(|at| names.get(at))
                    .ok_or(MALFORMED)?
                    .clone(),
            },
            Self::Set { bytes, names } => {
                let chosen = little(data, *bytes)?;
                (0..64)
                    .zip(names)
                    .filter(|(at, _)| chosen >> at & 1 == 1)
                    .map(|(_, name)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            }
            Self::Json { head } => {
                let bytes = sized(data, *head)?;
                // What an invalid value was stored as reads as null.
                if bytes.is_empty() {
                    return Ok("null".to_owned());
                }
                jsonb::Value::deserialize((), &mut ParseBuf(bytes))
                    .ok()
                    .and_then(|json| json.parse().ok())
                    .ok_or(MALFORMED)
                    .and_then(json_value)?
                    .to_string()
            }
        })
    }
}

/// Binary bytes as every family line carries them.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(2 + bytes.len() * 2);
    text.push_str("0x");
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Seconds since the Unix epoch as a UTC date and time.
fn utc(seconds: u64) -> String {
    // Days to a civil date, by 400-year eras counted from March.
    let days = seconds / 86_400 + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3_600 % 24, seconds / 60 % 60, seconds % 60);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// A logged JSON document as parsing the server's text of it gives.
fn json_value(json: JsonDom) -> Result<serde_json::Value, Refusal> {
    Ok(match json {
        JsonDom::Container(JsonContainer::Array(items)) => items
            .into_iter()
            .map(json_value)
            .collect::<Result<_, _>>()?,
        JsonDom::Container(JsonContainer::Object(fields)) => fields
            .into_iter()
            .map(|(name, value)| Ok((name, json_value(value)?)))
            .collect::<Result<serde_json::Map<_, _>, Refusal>>()?
            .into(),
        // The server writes a decimal as a bare number.
        JsonDom::Scalar(JsonScalar::Number(JsonNumber::Decimal(decimal))) => {
            serde_json::from_str(&decimal.to_string()).map_err(|_| Refusal("malformed"))?
        }
        JsonDom::Scalar(scalar) => scalar.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_seconds_become_utc_dates() {
        for (seconds, date) in [
            (1, "1970-01-01 00:00:01"),
            (951_782_400, "2000-02-29 00:00:00"),
            (951_868_799, "2000-02-29 23:59:59"),
            (1_735_689_599, "2024-12-31 23:59:59"),
            (2_147_483_647, "2038-01-19 03:14:07"),
        ] {
            assert_eq!(utc(seconds), date);
        }
    }

    /// The values whose sign or zero has a form of its own in the log.
    #[test]
    fn signs_and_zeros_are_read_as_logged() {
        let int = |bytes, unsigned| Kind::Int { bytes, unsigned };
        for (kind, logged, value) in [
            (int(3, false), &[0, 0, 0x80][..], "-8388608"),
            (int(3, true), &[0, 0, 0x80], "8388608"),
            (int(1, false), &[0xFF], "-1"),
            (int(8, true), &[0xFF; 8], "18446744073709551615"),
            (Kind::Time(0), &[0x7F, 0xFF, 0xFF], "-00:00:01"),
            (Kind::Time(2), &[0x7F, 0xFF, 0xFF, 0xF6], "-00:00:00.10"),
            (Kind::Time(1), &[0x80, 0, 1, 50], "00:00:01.5"),
            (Kind::Year, &[0], "0000"),
            (Kind::Year, &[1], "1901"),
            (
                Kind::Decimal {
                    precision: 4,
                    scale: 0,
                },
                &[0x87, 0x6C],
                "1900",
            ),
            (Kind::Timestamp(3), &[0; 6], "0000-00-00 00:00:00.000"),
        ] {
            let mut data = logged;
            assert_eq!(kind.take(&mut data).as_deref(), Ok(value), "{kind:?}");
            assert!(data.is_empty());
            assert_eq!(kind.take(&mut &logged[1..]), Err(MALFORMED));
        }
    }
}
