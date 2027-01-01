use crate::{layer_fields::JsonFields, projection::Packets};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io::Write};

pub(crate) fn write_json_value<W: Write>(output: &mut W, value: &Value) -> Result<i32, String> {
    serde_json::to_writer_pretty(&mut *output, value)
        .map_err(|error| format!("could not write JSON: {error}"))?;
    output
        .write_all(b"\n")
        .map_err(|error| format!("could not write JSON: {error}"))?;
    Ok(0)
}

pub(crate) fn write_json_section<W: Write>(
    output: &mut W,
    title: &str,
    result: &Result<Packets, String>,
) -> Result<(), String> {
    write_json_value_section(output, title, &result_json(result))
}

pub(crate) fn write_json_value_section<W: Write>(
    output: &mut W,
    title: &str,
    value: &Value,
) -> Result<(), String> {
    writeln!(output, "=== {title} ===")
        .map_err(|error| format!("could not write comparison heading: {error}"))?;
    serde_json::to_writer_pretty(&mut *output, value)
        .map_err(|error| format!("could not write comparison JSON: {error}"))?;
    output
        .write_all(b"\n")
        .map_err(|error| format!("could not terminate comparison JSON: {error}"))?;
    Ok(())
}

fn result_json(result: &Result<Packets, String>) -> Value {
    match result {
        Ok(value) => json!(value),
        Err(error) => json!({ "error": error }),
    }
}

pub(crate) fn json_diff(
    nata: &Result<Packets, String>,
    reference: &Result<Packets, String>,
) -> Value {
    match (nata, reference) {
        (Ok(nata), Ok(reference)) => Value::Array(packet_diff(nata, reference, false)),
        _ => json!([{
            "kind": "result",
            "nata": result_json(nata),
            "reference": result_json(reference),
        }]),
    }
}

pub(crate) fn first_difference(nata: &Packets, reference: &Packets) -> Option<String> {
    packet_diff(nata, reference, true)
        .first()
        .map(difference_heading)
}

fn packet_diff(nata: &Packets, reference: &Packets, stop_after_packet: bool) -> Vec<Value> {
    let mut differences = Vec::new();
    if nata.len() != reference.len() {
        differences.push(json!({
            "kind": "packet_count",
            "nata": nata.len(),
            "reference": reference.len(),
        }));
        if stop_after_packet {
            return differences;
        }
    }

    for (index, (nata, reference)) in nata.iter().zip(reference).enumerate() {
        let packet = index + 1;
        compare_fields(
            &mut differences,
            packet,
            None,
            &nata.frame,
            &reference.frame,
        );
        if nata.layers.len() != reference.layers.len() {
            differences.push(json!({
                "kind": "layer_count",
                "packet": packet,
                "nata": nata.layers.iter().map(|layer| &layer.kind).collect::<Vec<_>>(),
                "reference": reference.layers.iter().map(|layer| &layer.kind).collect::<Vec<_>>(),
            }));
        }
        for (index, (nata, reference)) in nata.layers.iter().zip(&reference.layers).enumerate() {
            let layer = index + 1;
            if nata.kind != reference.kind {
                differences.push(json!({
                    "kind": "layer",
                    "packet": packet,
                    "layer": layer,
                    "nata": nata.kind,
                    "reference": reference.kind,
                }));
            } else {
                compare_fields(
                    &mut differences,
                    packet,
                    Some(layer),
                    &nata.fields,
                    &reference.fields,
                );
            }
        }
        if stop_after_packet && !differences.is_empty() {
            break;
        }
    }
    differences
}

fn compare_fields(
    differences: &mut Vec<Value>,
    packet: usize,
    layer: Option<usize>,
    nata: &JsonFields,
    reference: &JsonFields,
) {
    let names: BTreeSet<_> = nata.keys().chain(reference.keys()).collect();
    for name in names {
        let (left, right) = (nata.get(name), reference.get(name));
        if left != right {
            differences.push(json!({
                "kind": "field",
                "packet": packet,
                "layer": layer,
                "field": name,
                "nata": left,
                "reference": right,
            }));
        }
    }
}

pub(crate) fn write_readable_diff_section<W: Write>(
    output: &mut W,
    title: &str,
    diff: &Value,
    color: bool,
    reference_name: &str,
) -> Result<(), String> {
    writeln!(output, "=== {title} ===")
        .map_err(|error| format!("could not write readable diff heading: {error}"))?;

    let Some(differences) = diff.as_array() else {
        writeln!(output, "@@ root @@")
            .map_err(|error| format!("could not write readable diff: {error}"))?;
        return write_readable_diff_values(output, diff, color, reference_name);
    };

    for difference in differences {
        let heading = difference_heading(difference);
        writeln!(output, "@@ {heading} @@")
            .map_err(|error| format!("could not write readable diff: {error}"))?;
        write_readable_diff_values(output, difference, color, reference_name)?;
    }

    Ok(())
}

fn difference_heading(difference: &Value) -> String {
    let kind = difference
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("difference");
    let packet = difference
        .get("packet")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let layer = difference.get("layer").and_then(Value::as_u64);
    match kind {
        "field" => {
            let field = difference
                .get("field")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if let Some(layer) = layer {
                format!("packet {packet}, layer {layer}, field {field}")
            } else {
                format!("packet {packet}, field {field}")
            }
        }
        "packet_count" => "packet count".to_string(),
        "layer_count" => format!("packet {packet}, layer count"),
        "layer" => format!("packet {packet}, layer {}", layer.unwrap_or_default()),
        _ => kind.to_string(),
    }
}

fn write_readable_diff_values<W: Write>(
    output: &mut W,
    difference: &Value,
    color: bool,
    reference_name: &str,
) -> Result<(), String> {
    let nata = difference.get("nata").unwrap_or(&Value::Null);
    let reference = difference.get("reference").unwrap_or(&Value::Null);
    write_readable_diff_value(output, '-', "Nata", nata, color, "\x1b[31m")?;
    write_readable_diff_value(output, '+', reference_name, reference, color, "\x1b[32m")
}

fn write_readable_diff_value<W: Write>(
    output: &mut W,
    marker: char,
    label: &str,
    value: &Value,
    color: bool,
    color_code: &str,
) -> Result<(), String> {
    let value = serde_json::to_string(value)
        .map_err(|error| format!("could not serialize readable diff value: {error}"))?;
    let line = format!("{marker} {label:6}: {value}");
    if color {
        write!(output, "{color_code}{line}\x1b[0m")
            .map_err(|error| format!("could not write readable diff: {error}"))?;
    } else {
        output
            .write_all(line.as_bytes())
            .map_err(|error| format!("could not write readable diff: {error}"))?;
    }
    output
        .write_all(b"\n")
        .map_err(|error| format!("could not write readable diff: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packets(value: Value) -> Packets {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn reports_field_changes_and_keeps_zero_distinct_from_missing() {
        let nata = packets(json!([{"frame": {}, "layers": [
            {"kind": "ip", "fields": {"ip.src": ["192.0.2.1"], "ip.flags": ["0"]}}
        ]}]));
        let reference = packets(json!([{"frame": {}, "layers": [
            {"kind": "ip", "fields": {"ip.src": ["192.0.2.2"]}}
        ]}]));
        assert_eq!(
            Value::Array(packet_diff(&nata, &reference, false)),
            json!([
                {"kind": "field", "packet": 1, "layer": 1, "field": "ip.flags", "nata": ["0"], "reference": null},
                {"kind": "field", "packet": 1, "layer": 1, "field": "ip.src", "nata": ["192.0.2.1"], "reference": ["192.0.2.2"]},
            ]),
        );
    }

    #[test]
    fn reports_missing_packets_and_ordered_layer_occurrences() {
        let first = json!({"kind": "ip", "fields": {"ip.src": ["192.0.2.1"]}});
        let second = json!({"kind": "ip", "fields": {"ip.src": ["198.51.100.1"]}});
        let transport = json!({"kind": "udp", "fields": {"udp.payload": ["00:ff"]}});
        let nata = packets(json!([{"frame": {}, "layers": [first, second, transport]}]));
        let reference = packets(json!([
            {"frame": {}, "layers": [second, transport, first]},
            {"frame": {}, "layers": []},
        ]));
        let diff = packet_diff(&nata, &reference, false);
        assert_eq!(diff[0]["kind"], "packet_count");
        assert_eq!(diff[1]["field"], "ip.src");
        assert_eq!(diff[2]["kind"], "layer");
        assert_eq!(diff[2]["layer"], 2);
        assert_eq!(
            first_difference(&nata, &reference).as_deref(),
            Some("packet count")
        );
    }

    #[test]
    fn reports_changed_payload_at_its_layer() {
        let packet = |payload| {
            packets(json!([{"frame": {}, "layers": [
                {"kind": "udp", "fields": {"udp.payload": [payload]}}
            ]}]))
        };
        assert_eq!(
            first_difference(&packet("00:ff"), &packet("00:fe")).as_deref(),
            Some("packet 1, layer 1, field udp.payload")
        );
    }
}
