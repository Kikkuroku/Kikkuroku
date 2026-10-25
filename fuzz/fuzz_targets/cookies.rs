#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| kc_fuzz::cookies(data));
