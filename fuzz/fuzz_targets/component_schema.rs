#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| kc_fuzz::component_schema(data));
