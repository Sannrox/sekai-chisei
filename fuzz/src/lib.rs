//! Fuzz target bodies, one per sample format `TraceExport` accepts.
//!
//! Each calls the parser production calls and ignores its result: an error is
//! the expected answer to malformed input. A panic, a hang, or more live heap
//! than [`heap_limit`] is a failure.
//!
//! The binaries in `fuzz_targets/` run these on nightly under
//! `scripts/ci/fuzz.py`. `crates/sekai-core/tests/fuzz_corpus.rs` includes
//! this file and replays `corpus/` and `regressions/` on stable.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use sekai_core::sekai::data_export::ExportFormat;
use sekai_core::sekai::export_fingerprint::parse_trace_sample;

pub type Target = fn(&[u8]);

/// Every target by its cargo-fuzz binary name.
pub const TARGETS: &[(&str, Target)] = &[
    ("csv", csv),
    ("json_lines", json_lines),
    ("parquet", parquet),
];

pub fn csv(data: &[u8]) {
    parse(ExportFormat::Csv, data);
}

pub fn json_lines(data: &[u8]) {
    parse(ExportFormat::JsonLines, data);
}

pub fn parquet(data: &[u8]) {
    parse(ExportFormat::Parquet, data);
}

/// Heap one input may add: 512 bytes per input byte, so 512 MiB at the 1 MiB
/// sample cap, plus 4 MiB, because the parsers allow every sample a fixed budget
/// of their own. Scaling with the input shows disproportionate growth on small
/// inputs, where a fuzzer spends its time.
const fn heap_limit(input_len: usize) -> usize {
    4 * 1024 * 1024 + 512 * input_len
}

fn parse(format: ExportFormat, data: &[u8]) {
    let limit = HEAP.live.load(Ordering::Relaxed) + heap_limit(data.len());
    HEAP.limit.store(limit, Ordering::Relaxed);
    let _ = parse_trace_sample(format, data);
    HEAP.limit.store(usize::MAX, Ordering::Relaxed);
}

/// Fails an allocation past the limit, which aborts the process: libFuzzer
/// then saves the input, and the replay test fails.
struct LimitedHeap {
    live: AtomicUsize,
    limit: AtomicUsize,
}

#[global_allocator]
static HEAP: LimitedHeap = LimitedHeap {
    live: AtomicUsize::new(0),
    limit: AtomicUsize::new(usize::MAX),
};

// SAFETY: every request goes to `System` unchanged or is refused with null.
unsafe impl GlobalAlloc for LimitedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = self.live.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        if live > self.limit.load(Ordering::Relaxed) {
            self.live.fetch_sub(layout.size(), Ordering::Relaxed);
            return std::ptr::null_mut();
        }
        // SAFETY: the caller upholds `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        self.live.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `pointer` came from `System.alloc` with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}
