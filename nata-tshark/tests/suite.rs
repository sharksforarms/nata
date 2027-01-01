#![cfg(unix)]

use std::{borrow::Cow, fs, path::Path, process::Command, time::Duration};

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
    assert!(log.contains("1 verified (1 opaque)"), "{}", log);
    let (ok, log) = run(unknown, "xfail:parse", "/bin/false");
    assert!(!ok && log.contains("got Unsupported"), "{}", log);
    fs::remove_file(manifest).unwrap();
}

#[test]
fn scapy_adapter_errors_fail_even_for_expected_mismatches() {
    let capture = "test_pcap_read_write.pcap";
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/pcaps");
    let dir = std::env::temp_dir().join(format!("nata-scapy-adapter-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("expectations.txt");
    fs::write(&manifest, format!("{capture} xfail:mismatch\n")).unwrap();
    let adapter = dir.join("adapter");
    for response in [r#"{"packets":[]}"#, r#"[{"frame":{},"layers":[]}]"#] {
        fs::write(&adapter, format!("printf '%s\\n' '{response}'\n")).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_nata-tshark"))
            .args(["suite", "--reference", "scapy"])
            .arg(&corpus)
            .arg(&manifest)
            .args(["--only", capture])
            .env("NATA_PYTHON", "/bin/sh")
            .env("NATA_SCAPY_ADAPTER", &adapter)
            .output()
            .unwrap();
        let log = String::from_utf8(output.stdout).unwrap();
        assert!(!output.status.success(), "{}", log);
        assert!(log.contains("invalid Scapy projection"), "{}", log);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn round_trips_continue_after_a_frame_fails_to_decode() {
    use nata::{
        datalink::pcapfile::{CaptureRecord, DataLink, PcapFileWriter, PcapHeader},
        prelude::*,
    };

    let dir = std::env::temp_dir().join(format!("nata-round-trips-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let header = PcapHeader {
        datalink: DataLink::ETHERNET,
        ..PcapHeader::default()
    };
    let valid = (Ether::default() / Ipv4::default() / Udp::new(1, 2) / Raw::new(b"data"))
        .finalize_into_bytes()
        .unwrap();
    let mut writer = PcapFileWriter::with_header(Vec::new(), header).unwrap();
    for data in [&[][..], &valid] {
        writer
            .write_record(&CaptureRecord {
                fcs_len: None,
                timestamp: Duration::ZERO,
                original_len: data.len() as u32,
                link_type: header.datalink,
                data: Cow::Borrowed(data),
            })
            .unwrap();
    }
    fs::write(dir.join("mixed.pcap"), writer.into_inner()).unwrap();
    let manifest = dir.join("expectations.txt");
    fs::write(&manifest, "mixed.pcap xfail:parse\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_nata-tshark"))
        .arg("suite")
        .arg(&dir)
        .arg(&manifest)
        .env("NATA_TSHARK", "/bin/false")
        .output()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    let log = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{}", log);
    assert!(
        log.contains("1 verified (0 opaque), 1 undecodable frames skipped"),
        "{}",
        log
    );
}
