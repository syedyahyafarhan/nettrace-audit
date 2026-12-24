import argparse
import ipaddress
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path


def load_packets(pcap_path: Path) -> list[dict]:
    cmd = [
        "tshark",
        "-r",
        str(pcap_path),
        "-Y",
        "dns or (tcp.flags.syn==1 and tcp.flags.ack==0)",
        "-T",
        "json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout or "[]")


def load_sni_hosts(pcap_path: Path) -> Counter[str]:
    cmd = [
        "tshark",
        "-r",
        str(pcap_path),
        "-Y",
        "tls.handshake.type==1",
        "-T",
        "fields",
        "-e",
        "tls.handshake.extensions_server_name",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    hosts = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return Counter(hosts)


def find_values(obj: object, target_key: str) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == target_key and isinstance(value, str):
                found.append(value)
            elif key == target_key and isinstance(value, list):
                found.extend(item for item in value if isinstance(item, str))
            else:
                found.extend(find_values(value, target_key))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(find_values(item, target_key))
    return found


def classify_ip(ip_str: str, local_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "invalid"
    if local_net and addr.version == local_net.version and addr in local_net:
        return "local-subnet"
    if addr.is_private:
        return "private"
    if addr.is_loopback:
        return "loopback"
    return "public"


def summarize(pcap_path: Path, local_subnet: str | None = None) -> None:
    local_net = ipaddress.ip_network(local_subnet, strict=False) if local_subnet else None
    packets = load_packets(pcap_path)
    sni_hosts = load_sni_hosts(pcap_path)

    dns_queries: Counter[str] = Counter()
    outbound_syn_targets: Counter[str] = Counter()
    remote_ports: Counter[str] = Counter()
    ip_scope: Counter[str] = Counter()

    for pkt in packets:
        layers = pkt.get("_source", {}).get("layers", {})

        # DNS queries (handles nested or list structures in tshark JSON)
        dns = layers.get("dns", {})
        for qname in find_values(dns.get("Queries", dns), "dns.qry.name"):
            dns_queries[qname] += 1

        # Outbound TCP SYNs only (SYN=1, ACK=0)
        tcp = layers.get("tcp", {})
        ip = layers.get("ip", {})
        flags = tcp.get("tcp.flags_tree", {})
        if flags.get("tcp.flags.syn") == "1" and flags.get("tcp.flags.ack") == "0":
            src_ip = ip.get("ip.src")
            dst_ip = ip.get("ip.dst")
            dst_port = tcp.get("tcp.dstport")
            if dst_ip and dst_port:
                scope = classify_ip(dst_ip, local_net)
                ip_scope[scope] += 1
                if scope == "public":
                    outbound_syn_targets[f"{dst_ip}:{dst_port}"] += 1
                    remote_ports[dst_port] += 1
                elif src_ip and classify_ip(src_ip, local_net) == "public":
                    outbound_syn_targets[f"INBOUND {src_ip}->{dst_ip}:{dst_port}"] += 1

    print(f"DNS queries (unique={len(dns_queries)}, total={sum(dns_queries.values())}):")
    for name, count in dns_queries.most_common(25):
        print(f"  {name} ({count})")

    print(f"\nSYN scope counts: {dict(ip_scope)}")
    print(f"Remote SYN ports: {dict(remote_ports.most_common())}")
    print(f"Public SYN targets (unique={len(outbound_syn_targets)}):")
    for target, count in outbound_syn_targets.most_common(25):
        print(f"  {target} ({count})")

    print(f"\nTLS SNI hosts (unique={len(sni_hosts)}, total={sum(sni_hosts.values())}):")
    for host, count in sni_hosts.most_common(25):
        print(f"  {host} ({count})")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Summarize DNS, outbound TCP SYNs, and TLS SNI.")
    parser.add_argument("pcap", type=Path, help="Path to .pcap or .pcapng file")
    parser.add_argument(
        "--local-subnet",
        default=None,
        help="Optional CIDR to mark as local-subnet (e.g. 192.168.100.0/24)",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    if not args.pcap.exists():
        print(f"File not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)
    summarize(args.pcap, args.local_subnet)