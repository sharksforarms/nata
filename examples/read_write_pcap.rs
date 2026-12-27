//! Copy original PCAP records, including timestamps and truncated frames.
use nata::datalink::pcapfile::PcapFile;
use std::{env, fs, process};

fn usage(program: &str) -> ! {
    eprintln!("usage: {program} <input.pcap> <output.pcap>");
    process::exit(2);
}

fn main() {
    let mut args = env::args();
    let program = args.next().unwrap_or_else(|| "read_write_pcap".into());
    let input = args.next().unwrap_or_else(|| usage(&program));
    let output = args.next().unwrap_or_else(|| usage(&program));
    if args.next().is_some() {
        usage(&program);
    }

    let input_path = fs::canonicalize(&input).expect("failed to resolve input PCAP path");
    if fs::canonicalize(&output).is_ok_and(|output_path| output_path == input_path) {
        eprintln!("input and output PCAP files must be different");
        process::exit(2);
    }

    let mut reader = PcapFile::open(&input).expect("failed to open input PCAP");
    let mut writer = PcapFile::create_with_header(&output, reader.header())
        .expect("failed to create output PCAP");
    let mut packet_count = 0;

    while let Some(record) = reader.next_record().expect("failed to read input PCAP") {
        writer
            .write_record(&record)
            .expect("failed to write record");
        packet_count += 1;
    }

    println!("Wrote {packet_count} packets to {output}");
}
