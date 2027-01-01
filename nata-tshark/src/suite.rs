use crate::{
    diff, nata_json,
    projection::{Reference, ReferenceError},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExpectedStatus {
    Pass,
    Mismatch,
    Unsupported,
    Parse,
    Capture,
}

#[derive(Default)]
struct SuiteCounts {
    pass: usize,
    xfail: usize,
    fail: usize,
    xpass: usize,
    unclassified: usize,
}

pub(crate) fn run_suite(
    corpus_dir: &Path,
    expectations_file: &Path,
    only: Option<&str>,
    reference: Reference,
    verify_checksums: bool,
) -> Result<i32, String> {
    let expectations = read_expectations(expectations_file)?;
    validate_expectations(corpus_dir, &expectations)?;

    let selected: Vec<(&String, &ExpectedStatus)> = expectations
        .iter()
        .filter(|(name, _)| only.is_none_or(|only| only == name.as_str()))
        .collect();

    if selected.is_empty() {
        return Err(match only {
            Some(name) => format!("unknown capture {name}"),
            None => "expectations file contains no captures".to_string(),
        });
    }

    println!(
        "{} JSON compatibility suite: {} capture(s)",
        reference.name(),
        selected.len()
    );

    let unclassified = if only.is_none() {
        unclassified_captures(corpus_dir, &expectations)?
    } else {
        Vec::new()
    };

    // Each comparison starts a separate reference decoder process. Bound peak memory
    // and keep output in manifest order regardless of completion order.
    let jobs = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let mut counts = SuiteCounts::default();
    let mut round_trips = nata_json::RoundTrips::default();
    for batch in selected.chunks(jobs) {
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .iter()
                .map(|(name, _)| {
                    scope.spawn(move || {
                        let mut counts = nata_json::RoundTrips::default();
                        let observed = run_case(
                            &corpus_dir.join(name),
                            &mut counts,
                            reference,
                            verify_checksums,
                        );
                        (observed, counts)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        for ((name, expected_status), (observed, frames)) in batch.iter().zip(results) {
            round_trips.checked += frames.checked;
            round_trips.opaque += frames.opaque;
            round_trips.undecodable += frames.undecodable;
            round_trips.read_errors += frames.read_errors;
            match observed {
                Ok((ExpectedStatus::Pass, _)) if **expected_status == ExpectedStatus::Pass => {
                    counts.pass += 1;
                    println!("PASS  {name}");
                }
                Ok((ExpectedStatus::Pass, _)) => {
                    counts.xpass += 1;
                    println!("XPASS {name}");
                }
                Ok((status, reason)) if **expected_status == status => {
                    counts.xfail += 1;
                    println!("XFAIL {name}: {reason}");
                }
                Ok((status, reason)) => {
                    counts.fail += 1;
                    println!(
                        "FAIL  {name}: expected {expected_status:?}, got {status:?}: {reason}"
                    );
                }
                Err(reason) => {
                    counts.fail += 1;
                    println!("FAIL  {name}: {reason}");
                }
            }
        }
    }

    counts.unclassified = unclassified.len();
    for name in &unclassified {
        println!("UNCLASSIFIED {name}");
    }

    println!();
    println!(
        "round trips: {} verified ({} opaque), {} undecodable frames skipped, {} capture read errors",
        round_trips.checked, round_trips.opaque, round_trips.undecodable, round_trips.read_errors
    );
    println!(
        "summary: {} pass, {} expected failure, {} failure, {} unexpected pass, {} unclassified",
        counts.pass, counts.xfail, counts.fail, counts.xpass, counts.unclassified
    );

    if counts.fail == 0 && counts.xpass == 0 && counts.unclassified == 0 {
        Ok(0)
    } else {
        Ok(1)
    }
}

// Only known comparison outcomes can appear in an expectations file.
// Tool, I/O and projection errors always fail the suite.
fn run_case(
    path: &Path,
    counts: &mut nata_json::RoundTrips,
    reference: Reference,
    verify_checksums: bool,
) -> Result<(ExpectedStatus, String), String> {
    use nata_json::Error;
    let nata = match nata_json::check_capture(path, counts, reference, verify_checksums) {
        Ok(value) => value,
        Err(Error::Capture(s)) => return Ok((ExpectedStatus::Capture, s)),
        Err(Error::Unsupported(s)) => return Ok((ExpectedStatus::Unsupported, s)),
        Err(Error::Parse(s)) => return Ok((ExpectedStatus::Parse, s)),
        Err(Error::Internal(s)) => return Err(s),
    };
    let expected = match reference.read(path, verify_checksums) {
        Ok(projection) => projection,
        Err(ReferenceError::Unsupported(reason)) => {
            return Ok((ExpectedStatus::Unsupported, reason))
        }
        Err(ReferenceError::Internal(reason)) => {
            return Err(format!(
                "{} JSON generation failed: {reason}",
                reference.name()
            ))
        }
    };
    if nata == expected {
        return Ok((ExpectedStatus::Pass, String::new()));
    }
    let reason = diff::first_difference(&nata, &expected).map_or_else(
        || "JSON mismatch".into(),
        |heading| format!("JSON mismatch at {heading}"),
    );
    Ok((ExpectedStatus::Mismatch, reason))
}

fn read_expectations(path: &Path) -> Result<BTreeMap<String, ExpectedStatus>, String> {
    let contents = fs::read_to_string(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let mut expectations = BTreeMap::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 2 {
            return Err(format!(
                "invalid expectations line {}: expected exactly capture name and status",
                line_number + 1
            ));
        }

        let status = match fields[1] {
            "pass" => ExpectedStatus::Pass,
            "xfail:mismatch" => ExpectedStatus::Mismatch,
            "xfail:unsupported" => ExpectedStatus::Unsupported,
            "xfail:parse" => ExpectedStatus::Parse,
            "xfail:capture" => ExpectedStatus::Capture,
            status => {
                return Err(format!(
                    "invalid expectations status {status} on line {}",
                    line_number + 1
                ));
            }
        };

        let name = fields[0].to_string();
        if expectations.insert(name.clone(), status).is_some() {
            return Err(format!("duplicate expectation for {name}"));
        }
    }

    Ok(expectations)
}

fn validate_expectations(
    corpus_dir: &Path,
    expectations: &BTreeMap<String, ExpectedStatus>,
) -> Result<(), String> {
    for name in expectations.keys() {
        let path = capture_path(corpus_dir, name)?;
        if !path.is_file() {
            return Err(format!(
                "expectations contain capture absent from corpus: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn unclassified_captures(
    corpus_dir: &Path,
    expectations: &BTreeMap<String, ExpectedStatus>,
) -> Result<Vec<String>, String> {
    let mut captures = Vec::new();
    collect_capture_names(corpus_dir, Path::new(""), &mut captures)?;
    captures.retain(|name| !expectations.contains_key(name));
    captures.sort();
    Ok(captures)
}

fn collect_capture_names(
    directory: &Path,
    relative_directory: &Path,
    captures: &mut Vec<String>,
) -> Result<(), String> {
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("could not read {}: {error}", directory.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "could not read an entry in {}: {error}",
                directory.display()
            )
        })?;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("could not inspect {}: {error}", entry.path().display()))?;
        let relative_path = relative_directory.join(entry.file_name());
        if file_type.is_dir() {
            collect_capture_names(&entry.path(), &relative_path, captures)?;
        } else if file_type.is_file() {
            let name = relative_path.to_str().ok_or_else(|| {
                format!(
                    "capture path is not valid UTF-8: {}",
                    relative_path.display()
                )
            })?;
            if is_capture_name(name) {
                captures.push(name.to_string());
            }
        }
    }
    Ok(())
}

fn is_capture_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(".pcap")
        || name.ends_with(".pcapng")
        || name.ends_with(".scap")
        || name.ends_with(".pcap.gz")
        || name.ends_with(".pcapng.gz")
        || name.ends_with(".scap.gz")
        || name.rsplit_once('.').is_some_and(|(base, suffix)| {
            base.ends_with(".pcapng")
                && !suffix.is_empty()
                && suffix.chars().all(|c| c.is_ascii_digit())
        })
}

pub(crate) fn capture_path(corpus_dir: &Path, name: &str) -> Result<PathBuf, String> {
    let capture_name = Path::new(name);
    if name.is_empty() || capture_name.is_absolute() {
        return Err(format!("invalid capture name {name:?}"));
    }
    if capture_name
        .components()
        .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(format!("capture name escapes capture directory: {name}"));
    }
    Ok(corpus_dir.join(capture_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, File},
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn finds_nested_unclassified_captures() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let corpus_dir =
            std::env::temp_dir().join(format!("nata-tshark-suite-{}-{unique}", std::process::id()));
        let captures_dir = corpus_dir.join("nested");
        fs::create_dir_all(&captures_dir).unwrap();
        File::create(captures_dir.join("known.pcap")).unwrap();
        File::create(captures_dir.join("new.pcapng.gz")).unwrap();
        File::create(captures_dir.join("notes.txt")).unwrap();

        let mut expectations = BTreeMap::new();
        expectations.insert("nested/known.pcap".to_string(), ExpectedStatus::Pass);

        assert_eq!(
            unclassified_captures(&corpus_dir, &expectations).unwrap(),
            vec!["nested/new.pcapng.gz"]
        );

        fs::remove_dir_all(corpus_dir).unwrap();
    }

    #[test]
    fn recognizes_numbered_pcapng_files() {
        assert!(is_capture_name("many_interfaces.pcapng.1"));
        assert!(is_capture_name("capture.PCAP.GZ"));
        assert!(!is_capture_name("capture.pcapng.backup"));
        assert!(!is_capture_name("notes.txt"));
    }

    #[test]
    fn allows_parent_components_in_corpus_path() {
        let corpus_dir = Path::new("target").join("wireshark").join("..");
        let expected = corpus_dir.join("sample.pcap");

        assert_eq!(capture_path(&corpus_dir, "sample.pcap").unwrap(), expected);
    }
}
