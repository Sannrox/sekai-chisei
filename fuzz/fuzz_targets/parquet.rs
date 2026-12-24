#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| sekai_fuzz::parquet(data));
