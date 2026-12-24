//! Dialect reader for files this crate writes.

use std::collections::HashMap;

use crate::thrift::{CompactReader, DecodeError, T_BIN, T_I32, T_I64, T_LIST, T_STRUCT};
use crate::{DecodeBudget, MAGIC, Table};

struct FileMeta {
    leaves: Vec<Leaf>,
    groups: Vec<RowGroup>,
}

struct Leaf {
    name: String,
    required: bool,
}

struct RowGroup {
    num_rows: i64,
    columns: Vec<ColumnChunk>,
}

struct ColumnChunk {
    data_page_offset: i64,
    num_values: i64,
}

pub fn decode(bytes: &[u8]) -> Result<Table, DecodeError> {
    if bytes.len() < 12 || bytes.get(..4) != Some(&MAGIC[..]) || !bytes.ends_with(&MAGIC) {
        return Err(DecodeError("not a parquet file"));
    }
    let len_at = bytes.len() - 8;
    let meta_len = bytes[len_at..]
        .first_chunk()
        .ok_or(DecodeError("truncated footer"))?;
    let meta_len = u32::from_le_bytes(*meta_len) as usize;
    let meta_start = len_at
        .checked_sub(meta_len)
        .ok_or(DecodeError("truncated footer"))?;
    if meta_start < 4 {
        return Err(DecodeError("truncated footer"));
    }
    let meta = parse_file_metadata(&bytes[meta_start..len_at])?;
    let id_column = meta
        .leaves
        .first()
        .is_some_and(|leaf| leaf.name == "id" && leaf.required);
    let mut rows = Vec::new();
    // The cap bounds rows across the whole file, not each group, so many
    // small-footprint row groups cannot multiply it.
    let mut rows_left = count_cap(bytes.len());
    let mut budget = DecodeBudget::for_input(bytes.len());
    // The writer lays pages out in order. Requiring that here means no byte
    // is decoded twice, however many column chunks the footer lists.
    let mut pages_end = MAGIC.len();
    for group in &meta.groups {
        let num_rows = bound_count(group.num_rows, rows_left)?;
        rows_left -= num_rows;
        budget.rows(num_rows)?;
        if group.columns.len() != meta.leaves.len() {
            return Err(DecodeError("column count"));
        }
        let mut columns: Vec<Vec<Option<String>>> = Vec::new();
        for (index, chunk) in group.columns.iter().enumerate() {
            let offset =
                usize::try_from(chunk.data_page_offset).map_err(|_| DecodeError("page offset"))?;
            if offset < pages_end {
                return Err(DecodeError("page offset"));
            }
            let page = bytes
                .get(offset..meta_start)
                .ok_or(DecodeError("page offset"))?;
            let num_values = bound_count(chunk.num_values, count_cap(bytes.len()))?;
            if num_values != num_rows {
                return Err(DecodeError("page row count"));
            }
            let (cells, page_len) =
                read_column(page, num_values, &meta.leaves[index], &mut budget)?;
            pages_end = offset + page_len;
            columns.push(cells);
        }
        for row_index in 0..num_rows {
            let mut id = String::new();
            let mut values = HashMap::new();
            for (col_index, leaf) in meta.leaves.iter().enumerate() {
                let cell = columns
                    .get(col_index)
                    .and_then(|column| column.get(row_index))
                    .cloned()
                    .flatten();
                if id_column && col_index == 0 {
                    id = cell.clone().unwrap_or_default();
                    continue;
                }
                if let Some(value) = cell {
                    values.insert(leaf.name.clone(), value);
                }
            }
            rows.push(crate::ExportRow { id, values });
        }
    }
    Ok(Table {
        columns: if id_column {
            meta.leaves
                .into_iter()
                .skip(1)
                .map(|leaf| leaf.name)
                .collect()
        } else {
            meta.leaves.into_iter().map(|leaf| leaf.name).collect()
        },
        id_column,
        rows,
    })
}

fn bound_count(claimed: i64, cap: usize) -> Result<usize, DecodeError> {
    let n = usize::try_from(claimed).map_err(|_| DecodeError("count exceeds input"))?;
    if n > cap {
        Err(DecodeError("count exceeds input"))
    } else {
        Ok(n)
    }
}

/// Sparse optional pages can store more rows than they have bytes. Eight times
/// the sample is enough for this dialect and still bounds TraceExport.
fn count_cap(input_len: usize) -> usize {
    input_len.saturating_mul(8)
}

fn parse_file_metadata(bytes: &[u8]) -> Result<FileMeta, DecodeError> {
    let mut reader = CompactReader::new(bytes);
    reader.begin_struct();
    let mut leaves = Vec::new();
    let mut groups = Vec::new();
    while let Some((id, ty)) = reader.next_field()? {
        match (id, ty) {
            (2, T_LIST) => {
                let (elem, len) = reader.read_list_header()?;
                if elem != T_STRUCT {
                    return Err(DecodeError("schema list"));
                }
                for index in 0..len {
                    reader.begin_struct();
                    let mut name = String::new();
                    let mut required = false;
                    let mut saw_repetition = false;
                    while let Some((field, field_ty)) = reader.next_field()? {
                        match (field, field_ty) {
                            (3, T_I32) => {
                                required = reader.read_i32()? == 0;
                                saw_repetition = true;
                            }
                            (4, T_BIN) => name = reader.read_str()?.to_string(),
                            (_, field_ty) => reader.skip_value(field_ty)?,
                        }
                    }
                    reader.end_struct()?;
                    if index > 0 {
                        if !saw_repetition {
                            return Err(DecodeError("schema repetition"));
                        }
                        leaves.push(Leaf { name, required });
                    }
                }
            }
            (4, T_LIST) => {
                let (elem, len) = reader.read_list_header()?;
                if elem != T_STRUCT {
                    return Err(DecodeError("row group list"));
                }
                for _ in 0..len {
                    groups.push(parse_row_group(&mut reader)?);
                }
            }
            (_, ty) => reader.skip_value(ty)?,
        }
    }
    reader.end_struct()?;
    Ok(FileMeta { leaves, groups })
}

fn parse_row_group(reader: &mut CompactReader<'_>) -> Result<RowGroup, DecodeError> {
    reader.begin_struct();
    let mut columns = Vec::new();
    let mut num_rows = 0i64;
    while let Some((id, ty)) = reader.next_field()? {
        match (id, ty) {
            (1, T_LIST) => {
                let (elem, len) = reader.read_list_header()?;
                if elem != T_STRUCT {
                    return Err(DecodeError("column list"));
                }
                for _ in 0..len {
                    columns.push(parse_column_chunk(reader)?);
                }
            }
            (3, T_I64) => num_rows = reader.read_i64()?,
            (_, ty) => reader.skip_value(ty)?,
        }
    }
    reader.end_struct()?;
    Ok(RowGroup { num_rows, columns })
}

fn parse_column_chunk(reader: &mut CompactReader<'_>) -> Result<ColumnChunk, DecodeError> {
    reader.begin_struct();
    let mut data_page_offset = 0i64;
    let mut num_values = 0i64;
    while let Some((id, ty)) = reader.next_field()? {
        match (id, ty) {
            (3, T_STRUCT) => {
                reader.begin_struct();
                while let Some((field, field_ty)) = reader.next_field()? {
                    match (field, field_ty) {
                        (5, T_I64) => num_values = reader.read_i64()?,
                        (9, T_I64) => data_page_offset = reader.read_i64()?,
                        (_, field_ty) => reader.skip_value(field_ty)?,
                    }
                }
                reader.end_struct()?;
            }
            (_, ty) => reader.skip_value(ty)?,
        }
    }
    reader.end_struct()?;
    Ok(ColumnChunk {
        data_page_offset,
        num_values,
    })
}

/// The cells of the page at the start of `bytes`, and the page's length.
fn read_column(
    bytes: &[u8],
    num_values: usize,
    leaf: &Leaf,
    budget: &mut DecodeBudget,
) -> Result<(Vec<Option<String>>, usize), DecodeError> {
    let mut reader = CompactReader::new(bytes);
    reader.begin_struct();
    let mut body_len = 0i32;
    let mut values = 0i32;
    while let Some((id, ty)) = reader.next_field()? {
        match (id, ty) {
            (2, T_I32) | (3, T_I32) => body_len = reader.read_i32()?,
            (5, T_STRUCT) => {
                reader.begin_struct();
                while let Some((field, field_ty)) = reader.next_field()? {
                    if field == 1 && field_ty == T_I32 {
                        values = reader.read_i32()?;
                    } else {
                        reader.skip_value(field_ty)?;
                    }
                }
                reader.end_struct()?;
            }
            (_, ty) => reader.skip_value(ty)?,
        }
    }
    reader.end_struct()?;
    if usize::try_from(values) != Ok(num_values) {
        return Err(DecodeError("page row count"));
    }
    let header_len = reader.position();
    let body_len = bound_count(i64::from(body_len), bytes.len().saturating_sub(header_len))?;
    let body = bytes
        .get(header_len..header_len + body_len)
        .ok_or(DecodeError("page body"))?;
    let cells = decode_page_body(body, num_values, leaf, budget)?;
    Ok((cells, header_len + body_len))
}

fn decode_page_body(
    body: &[u8],
    num_values: usize,
    leaf: &Leaf,
    budget: &mut DecodeBudget,
) -> Result<Vec<Option<String>>, DecodeError> {
    budget.slots(num_values)?;
    let (present, mut rest) = if leaf.required {
        (vec![true; num_values], body)
    } else {
        let (levels, rest) = read_definition_levels(body, num_values)?;
        (levels, rest)
    };
    let mut cells = Vec::with_capacity(num_values);
    for is_present in present {
        if !is_present {
            cells.push(None);
            continue;
        }
        let len_bytes = rest.first_chunk().ok_or(DecodeError("value length"))?;
        let len = u32::from_le_bytes(*len_bytes) as usize;
        rest = rest.get(4..).ok_or(DecodeError("value length"))?;
        let data = rest.get(..len).ok_or(DecodeError("value bytes"))?;
        rest = rest.get(len..).ok_or(DecodeError("value bytes"))?;
        let value = std::str::from_utf8(data).map_err(|_| DecodeError("value is not utf-8"))?;
        budget.cell(&leaf.name, value)?;
        cells.push(Some(value.to_string()));
    }
    Ok(cells)
}

fn read_definition_levels(
    body: &[u8],
    num_values: usize,
) -> Result<(Vec<bool>, &[u8]), DecodeError> {
    let len = u32::from_le_bytes(*body.first_chunk().ok_or(DecodeError("level length"))?) as usize;
    if len > body.len().saturating_sub(4) {
        return Err(DecodeError("count exceeds input"));
    }
    let encoded = body.get(4..4 + len).ok_or(DecodeError("level bytes"))?;
    let rest = body.get(4 + len..).ok_or(DecodeError("level bytes"))?;
    Ok((decode_levels(encoded, num_values)?, rest))
}

fn decode_levels(mut encoded: &[u8], num_values: usize) -> Result<Vec<bool>, DecodeError> {
    let mut levels = Vec::with_capacity(num_values);
    while levels.len() < num_values {
        let (header, next) = read_uleb128(encoded)?;
        encoded = next;
        if header & 1 == 0 {
            let count = (header >> 1) as usize;
            let value = *encoded.first().ok_or(DecodeError("rle value"))?;
            encoded = &encoded[1..];
            for _ in 0..count {
                if levels.len() == num_values {
                    break;
                }
                levels.push(value != 0);
            }
        } else {
            let groups = (header >> 1) as usize;
            for _ in 0..groups {
                let byte = *encoded.first().ok_or(DecodeError("bitpack"))?;
                encoded = &encoded[1..];
                for bit in 0..8 {
                    if levels.len() == num_values {
                        break;
                    }
                    levels.push(byte & (1 << bit) != 0);
                }
            }
        }
    }
    Ok(levels)
}

fn read_uleb128(data: &[u8]) -> Result<(u64, &[u8]), DecodeError> {
    let mut result = 0u64;
    let mut shift = 0;
    for (index, byte) in data.iter().copied().enumerate() {
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok((result, &data[index + 1..]));
        }
        shift += 7;
        if shift > 63 {
            return Err(DecodeError("varint overflow"));
        }
    }
    Err(DecodeError("truncated varint"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::thrift::CompactWriter;

    /// A file with a root-only schema and `groups` column-less row groups,
    /// each claiming `rows_per_group` rows.
    fn column_less_file(groups: usize, rows_per_group: i64) -> Vec<u8> {
        let mut meta = CompactWriter::new();
        meta.begin_struct();
        meta.begin_list_field(2, T_STRUCT, 1);
        meta.begin_struct();
        meta.write_str_field(4, "schema");
        meta.end_struct();
        meta.begin_list_field(4, T_STRUCT, groups);
        for _ in 0..groups {
            meta.begin_struct();
            meta.begin_list_field(1, T_STRUCT, 0);
            meta.write_i64_field(3, rows_per_group);
            meta.end_struct();
        }
        meta.end_struct();
        let mut file = MAGIC.to_vec();
        file.extend(&meta.buf);
        file.extend((meta.buf.len() as u32).to_le_bytes());
        file.extend(MAGIC);
        file
    }

    #[test]
    fn rows_are_bounded_across_row_groups() {
        let groups = 4;
        // 1000 and the cap below share a varint width, so the size is stable.
        let len = column_less_file(groups, 1000).len();
        let per_group = count_cap(len) as i64;
        let file = column_less_file(groups, per_group);
        assert_eq!(file.len(), len, "row counts must not change the file size");

        assert_eq!(
            decode(&file).err().map(|error| error.0),
            Some("count exceeds input")
        );
    }

    /// One row group of required columns, each page holding `rows` one-byte
    /// values. The footer names a column once, which our writer never does.
    fn required_columns(names: &[&str], rows: usize, share_page: bool) -> Vec<u8> {
        let mut file = MAGIC.to_vec();
        let mut offsets = Vec::new();
        for _ in names {
            if share_page && !offsets.is_empty() {
                offsets.push(offsets[0]);
                continue;
            }
            offsets.push(file.len() as i64);
            let mut header = CompactWriter::new();
            header.begin_struct();
            header.write_i32_field(3, (rows * 5) as i32);
            header.write_struct_field(5, |page| page.write_i32_field(1, rows as i32));
            header.end_struct();
            file.extend(header.buf);
            file.extend([1, 0, 0, 0, b'1'].repeat(rows));
        }
        let mut meta = CompactWriter::new();
        meta.begin_struct();
        meta.begin_list_field(2, T_STRUCT, names.len() + 1);
        meta.begin_struct();
        meta.end_struct();
        for name in names {
            meta.begin_struct();
            meta.write_i32_field(3, 0);
            meta.write_str_field(4, name);
            meta.end_struct();
        }
        meta.begin_list_field(4, T_STRUCT, 1);
        meta.begin_struct();
        meta.begin_list_field(1, T_STRUCT, names.len());
        for offset in offsets {
            meta.begin_struct();
            meta.write_struct_field(3, |chunk| {
                chunk.write_i64_field(5, rows as i64);
                chunk.write_i64_field(9, offset);
            });
            meta.end_struct();
        }
        meta.write_i64_field(3, rows as i64);
        meta.end_struct();
        meta.end_struct();
        file.extend(&meta.buf);
        file.extend((meta.buf.len() as u32).to_le_bytes());
        file.extend(MAGIC);
        file
    }

    #[test]
    fn column_chunks_cannot_share_a_page() {
        let own = decode(&required_columns(&["a", "b"], 8, false)).unwrap();
        assert_eq!(own.rows.len(), 8);
        let shared = decode(&required_columns(&["a", "b"], 8, true));
        assert_eq!(shared.err().map(|error| error.0), Some("page offset"));
    }

    /// Every cell copies its column name, so a long name times many short
    /// values must not outgrow the file.
    #[test]
    fn repeated_column_names_are_bounded_by_the_file_size() {
        let name = "n".repeat(20_000);
        let few = decode(&required_columns(&[&name], 100, false)).unwrap();
        assert_eq!(few.rows.len(), 100);
        let many = decode(&required_columns(&[&name], 5_000, false));
        assert_eq!(
            many.err().map(|error| error.0),
            Some("decoded table is too large for its input")
        );
    }

    /// The densest tables the writer produces, past the flat part of the
    /// budget: many cells or long names for few bytes.
    #[test]
    fn dense_writer_output_stays_within_the_budget() {
        for (columns, name_len, count) in [
            (1, 1, 1_000_000),
            (2, 1, 50_000),
            (300, 3, 2_000),
            (3, 5_000, 2_000),
        ] {
            let columns: Vec<String> = (0..columns)
                .map(|index| format!("{index:0>name_len$}"))
                .collect();
            for value in [None, Some("")] {
                let values = value
                    .iter()
                    .flat_map(|value| columns.iter().map(|name| (name.clone(), value.to_string())))
                    .collect();
                let rows = vec![
                    crate::ExportRow {
                        id: String::new(),
                        values,
                    };
                    count
                ];
                let file = crate::encode(&columns, false, &rows).unwrap();
                let table = decode(&file).expect("the writer's own output");
                assert!(table.rows == rows);
            }
        }
    }
}
