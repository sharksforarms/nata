#![cfg(all(feature = "std", feature = "libpcap", target_os = "linux"))]

use nata::prelude::*;
use std::{sync::mpsc, thread, time::Duration};

#[test]
#[ignore = "requires isolated Linux loopback and CAP_NET_RAW"]
fn blocked_receive_does_not_block_send() {
    let (mut rx, mut tx) = Interface::builder("lo")
        .read_timeout(Duration::from_millis(100))
        .open()
        .unwrap()
        .into_split();
    let (received, packet) = mpsc::channel();
    let (started, waiting) = mpsc::channel();
    thread::spawn(move || {
        started.send(()).unwrap();
        received.send(rx.read()).unwrap();
    });
    waiting.recv().unwrap();
    thread::sleep(Duration::from_millis(200));
    let (sent, result) = mpsc::channel();
    thread::spawn(move || {
        let bytes = (Ether::default() / Ipv4::default() / Udp::new(50001, 50002))
            .finalize_into_bytes()
            .unwrap();
        sent.send(tx.send_bytes(&bytes)).unwrap();
    });
    result
        .recv_timeout(Duration::from_secs(2))
        .expect("writer blocked by reader")
        .unwrap();
    assert!(packet
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap()
        .has::<Udp>());
}
