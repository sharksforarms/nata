use crate::projection::{Packets, ReferenceError};
use serde::Deserialize;
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Deserialize)]
struct AdapterRejection {
    status: String,
    frame: u64,
    link_type: u32,
}

pub(crate) fn run_scapy(path: &Path) -> Result<Packets, ReferenceError> {
    let python = env::var_os("NATA_PYTHON").unwrap_or_else(|| "python3".into());
    let adapter = env::var_os("NATA_SCAPY_ADAPTER")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scapy/decode.py"));
    let output = Command::new(python)
        .arg(&adapter)
        .arg(path)
        .output()
        .map_err(|error| ReferenceError::Internal(format!("could not run Scapy: {error}")))?;
    if !output.status.success() {
        let reason = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if output.status.code() == Some(3) {
            if let Ok(report) = serde_json::from_str::<AdapterRejection>(&reason) {
                if report.status == "unsupported_link_type" {
                    return Err(ReferenceError::Unsupported(format!(
                        "unsupported link type {} at frame {}",
                        report.link_type, report.frame
                    )));
                }
            }
        }
        return Err(ReferenceError::Internal(format!(
            "Scapy adapter exited with {}: {reason}",
            output.status
        )));
    }
    let packets: Packets = serde_json::from_slice(&output.stdout)
        .map_err(|error| ReferenceError::Internal(format!("invalid Scapy projection: {error}")))?;
    for (index, packet) in packets.iter().enumerate() {
        for key in [
            "frame.number",
            "frame.len",
            "frame.cap_len",
            "frame.link_type",
        ] {
            if !matches!(packet.frame.get(key).map(Vec::as_slice), Some([value]) if value.parse::<u64>().is_ok())
            {
                return Err(ReferenceError::Internal(format!(
                    "invalid Scapy projection: packet {} has no numeric {key}",
                    index + 1
                )));
            }
        }
        if packet.layers.iter().any(|layer| {
            layer.kind.is_empty()
                || layer.fields.is_empty()
                || layer.fields.values().any(Vec::is_empty)
        }) {
            return Err(ReferenceError::Internal(format!(
                "invalid Scapy projection: packet {} has an empty layer or field",
                index + 1
            )));
        }
    }
    Ok(packets)
}
