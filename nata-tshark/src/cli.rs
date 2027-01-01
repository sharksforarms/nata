use crate::{diff, nata_json, projection::Reference, suite};
use clap::{Args, Parser, Subcommand};
use std::{
    io::IsTerminal,
    path::{Path, PathBuf},
};

#[derive(Debug, Parser)]
#[command(
    name = "nata-tshark",
    about = "Compare Nata packet parsing with TShark or Scapy",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: CliCommand,
}

#[derive(Debug, Subcommand)]
enum CliCommand {
    /// Render Nata's common packet fields as JSON.
    Json(JsonArgs),
    /// Run the compatibility suite against a capture directory.
    Suite(SuiteArgs),
    /// Compare the packet projections for one capture.
    Compare(CompareArgs),
}

#[derive(Debug, Args)]
struct JsonArgs {
    /// Compare computed checksum status with TShark.
    #[arg(long)]
    verify_checksums: bool,
    #[arg(value_name = "CAPTURE")]
    capture: PathBuf,
}

#[derive(Debug, Args)]
struct SuiteArgs {
    /// Reference decoder to compare with Nata.
    #[arg(long, value_enum, default_value = "tshark")]
    reference: Reference,
    /// Compare computed checksum status with TShark.
    #[arg(long)]
    verify_checksums: bool,
    #[arg(value_name = "CAPTURES_DIR")]
    corpus_dir: PathBuf,
    #[arg(value_name = "EXPECTATIONS_FILE")]
    expectations_file: PathBuf,
    #[arg(long, value_name = "CAPTURE")]
    only: Option<String>,
}

#[derive(Debug, Args)]
struct CompareArgs {
    /// Reference decoder to compare with Nata.
    #[arg(long, value_enum, default_value = "tshark")]
    reference: Reference,
    /// Compare computed checksum status with TShark.
    #[arg(long)]
    verify_checksums: bool,
    #[arg(value_name = "CAPTURES_DIR")]
    corpus_dir: PathBuf,
    #[arg(value_name = "CAPTURE")]
    capture: String,
}

pub(crate) fn run() -> Result<i32, String> {
    match Cli::parse().command {
        CliCommand::Json(args) => run_json_command(&args.capture, args.verify_checksums),
        CliCommand::Suite(args) => {
            check_options(args.reference, args.verify_checksums)?;
            suite::run_suite(
                &args.corpus_dir,
                &args.expectations_file,
                args.only.as_deref(),
                args.reference,
                args.verify_checksums,
            )
        }
        CliCommand::Compare(args) => {
            check_options(args.reference, args.verify_checksums)?;
            run_compare_command(
                &args.corpus_dir,
                &args.capture,
                args.reference,
                args.verify_checksums,
            )
        }
    }
}

fn check_options(reference: Reference, verify_checksums: bool) -> Result<(), String> {
    if reference == Reference::Scapy && verify_checksums {
        return Err(
            "Scapy compares stored checksum values and does not support --verify-checksums".into(),
        );
    }
    Ok(())
}

fn run_json_command(capture_path: &Path, verify_checksums: bool) -> Result<i32, String> {
    let capture = nata_json::read_capture(capture_path)?;
    let value = nata_json::render_json(&capture, verify_checksums)?;
    let mut stdout = std::io::stdout();
    diff::write_json_value(&mut stdout, &value)
}

fn run_compare_command(
    corpus_dir: &Path,
    capture_name: &str,
    reference: Reference,
    verify_checksums: bool,
) -> Result<i32, String> {
    let capture_path = suite::capture_path(corpus_dir, capture_name)?;
    let nata = nata_json::check_capture(
        &capture_path,
        &mut nata_json::RoundTrips::default(),
        reference,
        verify_checksums,
    )
    .map_err(String::from);
    let expected = reference
        .read(&capture_path, verify_checksums)
        .map_err(String::from);
    let matches = match (&nata, &expected) {
        (Ok(nata), Ok(expected)) => nata == expected,
        _ => false,
    };

    let mut stdout = std::io::stdout();
    diff::write_json_section(&mut stdout, &format!("Nata JSON: {capture_name}"), &nata)?;
    diff::write_json_section(
        &mut stdout,
        &format!("{} JSON: {capture_name}", reference.name()),
        &expected,
    )?;

    if !matches {
        let diff = diff::json_diff(&nata, &expected);
        let color = stdout.is_terminal();
        diff::write_json_value_section(&mut stdout, &format!("JSON diff: {capture_name}"), &diff)?;
        diff::write_readable_diff_section(
            &mut stdout,
            &format!("Readable JSON diff: {capture_name}"),
            &diff,
            color,
            reference.name(),
        )?;
    }
    println!("comparison: {}", if matches { "MATCH" } else { "MISMATCH" });

    Ok(if matches { 0 } else { 1 })
}
