#[macro_use]
extern crate criterion;

use criterion::Criterion;
use std::hint::black_box;

use nata::layer::ether::Ether;
use nata::layer::ip::{Ipv4, Ipv6};
use nata::layer::raw::Raw;
use nata::layer::tcp::Tcp;
use nata::layer::udp::Udp;
use nata::layer::PacketLayer;

macro_rules! gen_header_bench {
    ($crit:ident, $name:ident, $data:expr, $layer:ident) => {
        $crit.bench_function(concat!(stringify!($name), "_from_bytes"), |b| {
            let data = $data.clone();
            b.iter(|| $layer::parse(black_box(&data)).expect("expected Ok"))
        });

        $crit.bench_function(concat!(stringify!($name), "_to_bytes"), |b| {
            let (_rest, layer) = $layer::parse(&$data.clone()).unwrap();
            b.iter(|| layer.to_bytes().expect("expected Ok"))
        });
    };
}

pub fn criterion_benchmark(c: &mut Criterion) {
    let parser = nata::Parser::new();
    let mut packet = Ether::default() / Ipv4::default() / Udp::new(1, 2) / Raw::new([7; 1400]);
    packet.finalize().unwrap();
    let bytes = packet.to_bytes().unwrap();
    c.bench_function("packet_parse_new", |b| {
        b.iter(|| nata::parse(black_box(&bytes)).unwrap())
    });
    c.bench_function("packet_parse_reuse", |b| {
        b.iter(|| parser.parse::<Ether>(black_box(&bytes)).unwrap())
    });
    c.bench_function("packet_refinalize", |b| {
        b.iter(|| black_box(&mut packet).finalize().unwrap())
    });
    c.bench_function("packet_encode", |b| {
        b.iter(|| black_box(&packet).to_bytes().unwrap())
    });
    let mut output = Vec::with_capacity(bytes.len());
    c.bench_function("packet_encode_into", |b| {
        b.iter(|| {
            output.clear();
            packet.encode_into(black_box(&mut output)).unwrap()
        })
    });
    c.bench_function("payload_copy", |b| {
        b.iter(|| black_box(packet.payload().unwrap()).to_vec())
    });
    gen_header_bench!(c, bench_raw, Raw::default().to_bytes().unwrap(), Raw);
    gen_header_bench!(c, bench_ether, Ether::default().to_bytes().unwrap(), Ether);
    gen_header_bench!(c, bench_ipv4, Ipv4::default().to_bytes().unwrap(), Ipv4);
    gen_header_bench!(c, bench_ipv6, Ipv6::default().to_bytes().unwrap(), Ipv6);
    gen_header_bench!(c, bench_tcp, Tcp::default().to_bytes().unwrap(), Tcp);
    gen_header_bench!(c, bench_udp, Udp::default().to_bytes().unwrap(), Udp);
}

criterion_group!(benches, criterion_benchmark);
criterion_main!(benches);
