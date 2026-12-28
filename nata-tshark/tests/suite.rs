#![cfg(unix)]

use std::{fs, path::Path, process::Command};

#[test]
fn expected_failures_require_the_declared_cause() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/pcaps");
    let manifest = std::env::temp_dir().join(format!("nata-status-{}.txt", std::process::id()));
    let run = |capture: &str, expected: &str, program: &str| {
        fs::write(&manifest, format!("{capture} {expected}\n")).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_nata-tshark"))
            .arg("suite")
            .arg(&corpus)
            .arg(&manifest)
            .args(["--only", capture])
            .env("NATA_TSHARK", program)
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    for program in ["/bin/false", "/bin/true"] {
        let (ok, log) = run("test_pcap_read_write.pcap", "xfail:mismatch", program);
        assert!(
            !ok && log.contains("TShark JSON generation failed"),
            "{}",
            log
        );
    }
    let unknown = "test_pcap_unhandled_read_write.pcap";
    let (ok, log) = run(unknown, "xfail:unsupported", "/bin/false");
    assert!(ok && log.contains("XFAIL"), "{}", log);
    let (ok, log) = run(unknown, "xfail:parse", "/bin/false");
    assert!(!ok && log.contains("got Unsupported"), "{}", log);
    fs::remove_file(manifest).unwrap();
}
