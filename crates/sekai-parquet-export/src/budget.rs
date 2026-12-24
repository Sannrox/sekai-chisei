//! Bound on what a decoded table may hold, relative to its encoded size.

use crate::{DecodeError, ExportRow};

/// Heap a decoded table may use. A short encoding can name many cells: a cell
/// repeats its column name, and a run of nulls costs a few bytes. Charge the
/// budget before building rows, so the cost stays linear in the input.
#[derive(Debug)]
pub struct DecodeBudget {
    left: usize,
}

impl DecodeBudget {
    /// Lets small sparse tables decode whatever their ratio.
    const BASE: usize = 1024 * 1024;
    /// The writer's densest tables need about 400: a full row group of one
    /// all-null column takes 62 bytes.
    const PER_INPUT_BYTE: usize = 448;
    /// A row whose map is empty, so it has no heap of its own.
    const ROW: usize = size_of::<ExportRow>();
    /// A cell without its text: its map slot and the map's spare slots.
    const CELL: usize = 192;
    /// An `Option<String>` and its presence flag.
    const SLOT: usize = size_of::<Option<String>>() + size_of::<bool>();

    pub fn for_input(len: usize) -> Self {
        Self {
            left: Self::BASE.saturating_add(len.saturating_mul(Self::PER_INPUT_BYTE)),
        }
    }

    pub fn rows(&mut self, count: usize) -> Result<(), DecodeError> {
        self.take(count.saturating_mul(Self::ROW))
    }

    /// One present cell, which holds a copy of its column name.
    pub fn cell(&mut self, name: &str, value: &str) -> Result<(), DecodeError> {
        self.take(
            Self::CELL
                .saturating_add(name.len())
                .saturating_add(value.len()),
        )
    }

    /// The slots of `count` cells, null or not, while columns become rows.
    pub(crate) fn slots(&mut self, count: usize) -> Result<(), DecodeError> {
        self.take(count.saturating_mul(Self::SLOT))
    }

    fn take(&mut self, bytes: usize) -> Result<(), DecodeError> {
        self.left = self
            .left
            .checked_sub(bytes)
            .ok_or(DecodeError("decoded table is too large for its input"))?;
        Ok(())
    }
}
