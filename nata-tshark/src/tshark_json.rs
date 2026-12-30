use crate::layer_fields::{set_field, JsonFields};
use serde_json::Value;
use std::{env, path::Path, process::Command};

const TSHARK_PROGRAM_ENV: &str = "NATA_TSHARK";

// Compare every field in the protocol trees represented by Nata. This is a
// protocol-level boundary, not a field allowlist: newly emitted fields under
// one of these trees will be reported until they are handled or deliberately
// ignored below.
const TSHARK_COMPARE_LAYERS: &[&str] = &[
    "frame", "sll", "null", "eth", "ip", "ipv6", "tcp", "udp", "icmp",
];

// TShark reports useful protocol fields alongside capture metadata, derived
// values, and dissector details that Nata does not currently represent. These
// patterns are intentionally an ignore list rather than a list of fields to
// include. A new field outside this list appears in the JSON diff.
const TSHARK_IGNORE_FIELDS: &[&str] = &[
    "_ws*",
    "data*",
    "frame.section_number",
    "frame.interface_id*",
    "frame.interface_description",
    "frame.encap_type",
    "frame.encoding",
    "frame.time*",
    "frame.offset_shift",
    "frame.marked",
    "frame.ignored",
    "frame.protocols",
    "frame.p2p_dir",
    "frame.packet_flags*",
    "sll.src*",
    "sll.unused",
    "eth.addr*",
    "eth.dst.*",
    "eth.dst_resolved",
    "eth.ig",
    "eth.lg",
    "eth.padding*",
    "eth.src.*",
    "eth.src_resolved",
    "eth.stream",
    "eth.trailer",
    "ip.addr",
    "ip.checksum_calculated",
    "ip.dsfield.*",
    "ip.dst_host",
    "ip.flags.*",
    "ip.host",
    "ip.opt*",
    "ip.src_host",
    "ip.stream",
    "ip.ttl.lncb",
    "ipv6.dst_host",
    "ipv6.dst_slaac_mac",
    "ipv6.dstopts*",
    "ipv6.hopopts*",
    "ipv6.opt*",
    "ipv6.addr",
    "ipv6.host",
    "ipv6.slaac_mac",
    "ipv6.src_host",
    "ipv6.src_slaac_mac",
    "ipv6.stream",
    "ipv6.tclass.*",
    "tcp.ack_raw",
    "tcp.analysis*",
    "tcp.completeness*",
    "tcp.connection*",
    "tcp.fingerprint*",
    "tcp.flags.*",
    "tcp.len",
    "tcp.nxtseq",
    "tcp.option*",
    "tcp.options*",
    "tcp.payload",
    "tcp.port",
    "tcp.pdu.size",
    "tcp.reassembled_in",
    "tcp.reset_cause",
    "tcp.segment_data",
    "tcp.seq_raw",
    "tcp.stream",
    "tcp.stream.*",
    "tcp.time*",
    "tcp.window_size",
    "tcp.window_size_scalefactor",
    "mptcp.*",
    "udp.port",
    "udp.pdu.size",
    "udp.stream",
    "udp.stream.*",
    "udp.time*",
    "icmp.data",
    "icmp.data_time*",
    "icmp.ident_le",
    "icmp.resp_to",
    "icmp.resptime",
    "icmp.seq_le",
    "icmp.unused",
];

pub(crate) fn run_tshark_json(path: &Path, verify_checksums: bool) -> Result<Value, String> {
    let program = env::var_os(TSHARK_PROGRAM_ENV).unwrap_or_else(|| "tshark".into());
    let mut command = Command::new(program);
    command
        .arg("-n")
        .arg("-o")
        .arg("tcp.relative_sequence_numbers:FALSE")
        .arg("-o")
        .arg("eth.check_fcs:FALSE")
        .arg("--no-duplicate-keys")
        .arg("-r")
        .arg(path)
        .arg("-T")
        .arg("json")
        // Omit unrelated application trees before serializing large captures.
        .arg("-J")
        .arg(TSHARK_COMPARE_LAYERS.join(" "));

    if verify_checksums {
        for protocol in ["ip", "tcp", "udp"] {
            command
                .arg("-o")
                .arg(format!("{protocol}.check_checksum:TRUE"));
        }
    }

    let output = command
        .output()
        .map_err(|error| format!("could not run TShark: {error}"))?;
    if !output.status.success() {
        let status = output
            .status
            .code()
            .map_or_else(|| "signal".to_string(), |code| code.to_string());
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            String::new()
        } else {
            format!(": {stderr}")
        };
        return Err(format!("TShark exited with status {status}{detail}"));
    }

    let value: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("could not parse TShark JSON: {error}"))?;
    normalize_tshark_json(value, verify_checksums)
}

fn normalize_tshark_json(value: Value, verify_checksums: bool) -> Result<Value, String> {
    let packets = value
        .as_array()
        .ok_or_else(|| "TShark JSON root is not an array".to_string())?;
    let mut normalized = Vec::with_capacity(packets.len());

    for (index, packet) in packets.iter().enumerate() {
        let layers = packet
            .get("_source")
            .and_then(|source| source.get("layers"))
            .and_then(Value::as_object)
            .ok_or_else(|| format!("TShark JSON packet {} has no _source.layers", index + 1))?;
        let mut fields = JsonFields::new();
        for (layer_name, layer) in layers {
            if TSHARK_COMPARE_LAYERS.contains(&layer_name.as_str()) {
                flatten_tshark_fields(layer, &mut fields, false)?;
            }
        }
        // TShark can export a zero-byte UDP payload as an empty string.
        // Nata omits the field when there are no payload bytes.
        if matches!(fields.get("udp.payload").map(Vec::as_slice), Some([payload]) if payload.is_empty())
        {
            fields.remove("udp.payload");
        }
        if !verify_checksums {
            for field in [
                "ip.checksum.status",
                "tcp.checksum.status",
                "udp.checksum.status",
                "icmp.checksum.status",
            ] {
                fields.remove(field);
            }
        }
        normalized.push(fields);
    }

    serde_json::to_value(normalized)
        .map_err(|error| format!("could not normalize TShark JSON: {error}"))
}

fn flatten_tshark_fields(
    value: &Value,
    fields: &mut JsonFields,
    inside_icmp_error: bool,
) -> Result<(), String> {
    match value {
        Value::Object(object) => {
            let inside_icmp_error = inside_icmp_error
                || matches!(
                    object.get("icmp.type").and_then(Value::as_str),
                    Some("3" | "4" | "5" | "11" | "12")
                );
            for (name, value) in object {
                // An ICMP error can contain another IP packet. Nata preserves
                // that quote as ICMP data, so compare only the outer fields.
                if inside_icmp_error && !name.starts_with("icmp.") {
                    continue;
                }
                if let Some(protocol) = name.strip_suffix(".checksum_tree") {
                    let field = format!("{protocol}.checksum.status");
                    if let Some(status) = value.get(&field) {
                        set_field(fields, &field, json_field_value(status)?);
                    }
                    continue;
                }
                if is_ignored_tshark_field(name) {
                    continue;
                }

                match value {
                    Value::Object(_) => flatten_tshark_fields(value, fields, inside_icmp_error)?,
                    Value::Array(values) => {
                        if values.iter().all(Value::is_object) {
                            for value in values {
                                flatten_tshark_fields(value, fields, inside_icmp_error)?;
                            }
                        } else {
                            for value in values {
                                set_field(fields, name, json_field_value(value)?);
                            }
                        }
                    }
                    value => {
                        set_field(fields, name, json_field_value(value)?);
                    }
                }
            }
        }
        Value::Array(values) if values.iter().all(Value::is_object) => {
            for value in values {
                flatten_tshark_fields(value, fields, inside_icmp_error)?;
            }
        }
        _ => return Err(format!("TShark protocol tree is not an object: {value}")),
    }

    Ok(())
}

fn is_ignored_tshark_field(name: &str) -> bool {
    name.ends_with("_tree")
        || TSHARK_IGNORE_FIELDS.iter().any(|pattern| {
            pattern
                .strip_suffix('*')
                .map_or(name == *pattern, |prefix| name.starts_with(prefix))
        })
}

fn json_field_value(value: &Value) -> Result<String, String> {
    match value {
        Value::String(value) => Ok(value.clone()),
        Value::Number(value) => Ok(value.to_string()),
        Value::Bool(value) => Ok(value.to_string()),
        Value::Null => Ok("null".to_string()),
        Value::Array(_) | Value::Object(_) => {
            Err(format!("TShark field value is not scalar: {value}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preserves_udp_payload_bytes() {
        let input = json!([{"_source": {"layers": {"udp": {"udp.payload": "00:ff"}}}}]);
        assert_eq!(
            normalize_tshark_json(input, false).unwrap(),
            json!([{"udp.payload": ["00:ff"]}])
        );
    }

    #[test]
    fn compares_outer_icmp_error_fields_without_flattening_the_quote() {
        let input = json!([{"_source": {"layers": {
            "ip": {"ip.src": "192.0.2.1"},
            "icmp": {
                "icmp.type": "3",
                "icmp.code": "3",
                "icmp.checksum": "0xabcd",
                "ip": {"ip.src": "198.51.100.2"},
                "udp": {"udp.dstport": "53"},
                "dns": {"dns.id": "0x002a"}
            }
        }}}]);
        let expected = json!([{
            "ip.src": ["192.0.2.1"],
            "icmp.type": ["3"],
            "icmp.code": ["3"],
            "icmp.checksum": ["0xabcd"]
        }]);
        assert_eq!(
            normalize_tshark_json(input.clone(), false).unwrap(),
            expected
        );

        let mut different_outer_header = input;
        different_outer_header[0]["_source"]["layers"]["icmp"]["icmp.code"] = json!("1");
        assert_ne!(
            normalize_tshark_json(different_outer_header, false).unwrap(),
            expected,
        );
    }

    #[test]
    fn normalized_tshark_json_flattens_layers_and_applies_ignore_list() {
        let input = json!([{
            "_index": "packets-2026-09-04",
            "_source": {
                "layers": {
                    "frame": {
                        "frame.number": "1",
                        "frame.len": "60",
                        "frame.encoding": "0",
                        "frame.time": "not comparable"
                    },
                    "ip": {
                        "ip.src": "192.0.2.1",
                        "ip.stream": "0",
                        "ip.new_field": "visible",
                        "ip.flags_tree": {
                            "ip.flags.df": "1"
                        }
                    },
                    "tcp": [
                        {"tcp.srcport": "1234", "tcp.stream.pnum": "1", "tcp.fingerprint.raw": "2,4"},
                        {"tcp.srcport": "4321"},
                        {"tcp.dstport": "5678"}
                    ],
                    "http": {
                        "http.request.method": "GET"
                    }
                }
            }
        }]);

        assert_eq!(
            json!([{
                "frame.number": ["1"],
                "frame.len": ["60"],
                "ip.new_field": ["visible"],
                "ip.src": ["192.0.2.1"],
                "tcp.dstport": ["5678"],
                "tcp.srcport": ["1234", "4321"]
            }]),
            normalize_tshark_json(input, false).unwrap()
        );
    }
}
