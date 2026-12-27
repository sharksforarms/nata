#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(packet) = nata::parse(data) {
        let _ = packet.validate();
        let _ = packet.verify_checksums();
        if let Ok(bytes) = packet.to_bytes() {
            assert_eq!(bytes, data);
        }
    }
});
