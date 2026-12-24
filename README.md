# nettrace-audit

A lightweight CLI and capture-analysis project built around **Wireshark / `tshark`** to correlate DNS queries, outbound TCP 3-way handshake starts (`SYN` without `ACK`), and TLS ClientHello SNI hosts—paired with starter host-firewall rules for defensive review.

## What It Traces

- **DNS queries (`dns.qry.name`):** Tracks requested domains and query counts, helping spot fan-out across CDNs, analytics, and ad SDKs.
- **Outbound TCP SYNs (`tcp.flags.syn==1` and `tcp.flags.ack==0`):** Isolates connection attempts to remote ports (such as `443` or `53`) without polluting destinations with inbound `SYN-ACK` packets sent to local ephemeral ports.
- **TLS ClientHello SNI (`tls.handshake.type==1`):** Extracted via `tshark -T fields` (`tls.handshake.extensions_server_name`) for consistent results across dissections where nested `tshark -T json` trees can be missed.
- **Optional subnet scoping (`--local-subnet`):** Classifies target IPs against a local CIDR block vs. private, loopback, or public ranges.

## Repository Layout

```text
nettrace-audit/
├── README.md
├── .gitignore
├── captures/                 # Raw captures ignored by Git
├── docs/
│   └── annotated-capture.md  # Optional sanitized notes + frame numbers
├── rules/
│   └── sample_host_rules.json
└── src/
    └── pcap_tracer.py