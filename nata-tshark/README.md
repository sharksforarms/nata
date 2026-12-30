# Differential tests with TShark

Stable CI runs two independent suites. Both decode the same capture with Nata
and TShark, then compare normalized JSON fields packet by packet. The
[comparison rules](src/tshark_json.rs) cover frame metadata,
Ethernet, Linux cooked capture, BSD loopback, IPv4, IPv6, TCP, UDP and ICMP.
A match only covers the compared fields.

Both suites also re-encode every frame Nata can read and decode, including
unsupported link types preserved as raw bytes. They compare the result with
the captured frame bytes. A round-trip mismatch fails the suite even for a
capture with an expected comparison failure. The summary reports frames
that could not be decoded and capture read errors. This checks frame bytes
independently of the PCAP or PCAPNG container.

The Scapy suite also uses `--verify-checksums` to compare checksum verdicts
for IPv4, TCP, UDP, and ICMPv4. It includes valid, deliberately incorrect, and
omitted checksums. The Wireshark corpus compares stored values by default,
since captures can contain checksum offloading artifacts.

## Running the suites

Run the commands below from the repository root. Docker builds
TShark from the [pinned Wireshark commit](wireshark-revision)
and bundles that checkout’s `test/captures` directory alongside the binary.
BuildKit caches this stage separately from the Rust tools. Rebuild after a pin
change, then run either suite locally with the same commands as CI.

```sh
docker compose build build
docker compose run --rm build just tshark-scapy
docker compose run --rm build just tshark-test
```

## Captures and expectations

The [Scapy generator](tests/scapy/generate.py) writes temporary
PCAPs with fixed timestamps and addresses. Both suites compare UDP payload
bytes to catch boundary errors such as Ethernet padding. Add a named
case and its [expectation](tests/scapy/expectations.txt) together.
The Wireshark suite uses its own
[expectations](tests/wireshark_expectations.txt).
Outside Docker, set `NATA_TSHARK` to the matching executable. The recipe
fetches a sparse checkout under `target/wireshark-tests/` unless you set
`NATA_WIRESHARK_DIR` to an existing checkout.

Use `pass` for matches. Record known differences by cause with
`xfail:mismatch` for different JSON fields, `xfail:unsupported` for opaque
link types, `xfail:parse` for packet decoding errors and `xfail:capture` for
malformed capture records. A change of category fails the suite. TShark
execution and JSON errors always fail when the reference runs. Missing captures,
unclassified captures, unexpected failures and unexpected passes fail the suite.
To inspect one case, append its filename. This prints both projections and
returns a nonzero status on any difference, including a known one.

```sh
docker compose run --rm build just tshark-scapy ethernet-padding.pcap
```

## Other corpora

For other corpora, pass the directory containing captures and a text file
with one `relative/path.pcap pass` or `relative/path.pcap xfail:mismatch` per line.

```sh
cargo run -p nata-tshark -- suite path/to/captures expectations.txt
cargo run -p nata-tshark -- compare path/to/captures example.pcap
```
