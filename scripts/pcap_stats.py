#!/usr/bin/env python3
"""
pcap_stats.py — profile a packet capture into a redacted JSON summary.

Design constraint that shapes everything here:
    This tool never writes packet payloads, hostnames, MAC addresses,
    or credential values to its output. It writes *counts*, *protocol
    distributions*, and *classes of finding*. The output is safe to commit.

That is not a limitation, it is the point. A network capture of a real
home or office contains the names of people's devices, their addresses,
and whatever they typed into a form. Any tool that dumps that into a
report has made publishing the report dangerous.

Usage:
    python pcap_stats.py capture.pcapng --out summary.json
    python pcap_stats.py capture.pcapng --full      # adds the findings pass

Requires: scapy  (pip install scapy)

Author: Lennox Nyemba
Licence: MIT
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

try:
    from scapy.all import PcapReader, IP, IPv6, TCP, UDP, DNS, ARP, Raw
except ImportError:
    sys.exit("scapy not installed.  pip install scapy")


# --- what counts as private ------------------------------------------------
PRIVATE_RE = re.compile(
    r"^(10\.|192\.168\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.)"
)
MULTICAST_RE = re.compile(r"^(22[4-9]\.|23[0-9]\.|239\.)")


def is_private(ip: str) -> bool:
    return bool(PRIVATE_RE.match(ip))


def is_multicast(ip: str) -> bool:
    return bool(MULTICAST_RE.match(ip))


def classify_host_role(counts: dict[str, int]) -> dict[str, list[int]]:
    """
    Split hosts into buckets by packet volume WITHOUT revealing which host
    is which. The output is indices, not addresses.

    This is the compromise that makes the summary publishable: a reader
    can see "one host accounted for 86% of traffic" without learning that
    the host is called BENJAMIN and has MAC f4:7b:...
    """
    ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    private = [(ip, c) for ip, c in ranked if is_private(ip)]
    public = [(ip, c) for ip, c in ranked if not is_private(ip) and not is_multicast(ip)]
    return {
        "private_hosts": [c for _, c in private],
        "public_hosts": [c for _, c in public],
    }


# --- finding detectors -----------------------------------------------------
# Each returns (count, evidence_class) and NEVER the matched value.

CRED_PATTERNS = [
    (re.compile(rb"(?i)password=([^&\s\r\n]+)"), "password form field"),
    (re.compile(rb"(?i)passwd=([^&\s\r\n]+)"), "passwd form field"),
    (re.compile(rb"(?i)pwd=([^&\s\r\n]+)"), "pwd form field"),
    (re.compile(rb"(?i)authorization:\s*(basic|digest)\s"), "Authorization header"),
    (re.compile(rb"(?i)set-cookie:\s*([^\r\n]*)"), "Set-Cookie header"),
]

LOGIN_POST_RE = re.compile(rb"^POST\s+(\S*(?:login|auth|signin|session)\S*)", re.I)


@dataclass
class Findings:
    """Counting structures only. No payload, no addresses, no names."""
    cleartext_cred_events: int = 0
    cleartext_cred_classes: dict[str, int] = field(default_factory=dict)
    http_login_posts: int = 0
    http_request_packets: int = 0
    https_packets: int = 0
    http_to_gateway: int = 0
    ssdp_notify: int = 0
    ssdp_search: int = 0
    mdns_packets: int = 0
    arp_frames: int = 0
    tcp_syn: int = 0
    tcp_rst: int = 0
    # A host with an unusually high ratio of new connections to one peer.
    # Counted, never named — the point is "this pattern exists", not "who".
    high_connection_churn_peers: int = 0
    non_private_peer_exceeding_gateway: int = 0


def analyse_findings(path: str, gateway_hint: str | None = None) -> Findings:
    """
    Second pass, only run with --full.

    Deliberately counts rather than extracts. A count answers "is there a
    problem" without handing anyone the problem.
    """
    f = Findings()
    syn_only: dict[str, int] = collections.Counter()
    established: set[str] = set()

    with PcapReader(path) as pr:
        for p in pr:
            if ARP in p:
                f.arp_frames += 1
                continue
            if IP not in p:
                continue
            ip = p[IP]

            if UDP in p:
                if ip.dst == "239.255.255.250" or ip.src == "239.255.255.250":
                    if Raw in p:
                        pl = bytes(p[Raw].load)
                        if b"NOTIFY" in pl:
                            f.ssdp_notify += 1
                        elif b"M-SEARCH" in pl:
                            f.ssdp_search += 1
                if ip.dst == "224.0.0.251" or ip.src == "224.0.0.251":
                    f.mdns_packets += 1

            if TCP in p:
                tcp = p[TCP]
                flags = int(tcp.flags)
                if flags & 0x02 and not flags & 0x10:
                    f.tcp_syn += 1
                    syn_only[ip.dst] += 1
                if flags & 0x12:
                    established.add(ip.dst)
                if flags & 0x04:
                    f.tcp_rst += 1

                if tcp.dport == 443 or tcp.sport == 443:
                    f.https_packets += 1
                if tcp.dport == 80 or tcp.sport == 80:
                    if Raw in p:
                        pl = bytes(p[Raw].load)
                        if pl.startswith((b"GET ", b"POST ", b"HEAD ")):
                            f.http_request_packets += 1
                        if gateway_hint and ip.dst == gateway_hint:
                            f.http_to_gateway += 1
                        m = LOGIN_POST_RE.match(pl)
                        if m:
                            f.http_login_posts += 1

                if Raw in p:
                    pl = bytes(p[Raw].load)
                    for rx, label in CRED_PATTERNS:
                        if rx.search(pl):
                            f.cleartext_cred_events += 1
                            f.cleartext_cred_classes[label] = (
                                f.cleartext_cred_classes.get(label, 0) + 1
                            )
                            break  # one event per packet, not per pattern

    # Characterise connection behaviour by peer, without recording the peer.
    #
    # The hypothesis I tested first was "some host is unreachable, so SYNs go
    # unanswered". That was wrong — every high-SYN peer did return SYN-ACKs.
    # The real pattern is connection churn: a host opening thousands of short
    # connections to one internal peer while also attempting a non-private
    # address repeatedly. The check below detects that shape rather than the
    # shape I assumed it would be.
    gateway_syn = syn_only.get(gateway_hint, 0) if gateway_hint else 0
    for dst, n in syn_only.items():
        if n < 100:
            continue
        if dst in established and n > 1000:
            f.high_connection_churn_peers += 1
        if not is_private(dst) and gateway_syn and n > gateway_syn:
            f.non_private_peer_exceeding_gateway += 1

    return f


# --- main profile ----------------------------------------------------------
def profile(path: str) -> dict:
    proto = collections.Counter()
    ip_counts: collections.Counter = collections.Counter()
    tcp_ports: collections.Counter = collections.Counter()
    udp_ports: collections.Counter = collections.Counter()
    dns_qtypes: collections.Counter = collections.Counter()
    buckets: collections.Counter = collections.Counter()

    n = 0
    total_bytes = 0
    first_ts = last_ts = None

    with PcapReader(path) as pr:
        for p in pr:
            n += 1
            ts = float(p.time)
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            total_bytes += len(p)
            buckets[int(ts) // 60] += 1

            if IP in p:
                proto["IPv4"] += 1
                ip_counts[p[IP].src] += 1
                ip_counts[p[IP].dst] += 1
                if TCP in p:
                    proto["TCP"] += 1
                    tcp_ports[p[TCP].dport] += 1
                if UDP in p:
                    proto["UDP"] += 1
                    udp_ports[p[UDP].dport] += 1
                    if DNS in p:
                        proto["DNS"] = proto.get("DNS", 0) + 1
                    # Query types are counted for BOTH directions. A response
                    # carries the same question as the query it answers, so
                    # counting only qr==0 double-counts nothing but halves the
                    # sample; counting both gives the true rate and makes the
                    # numbers reproducible against dns_profile.py.
                    if DNS in p:
                        # A DNS layer can exist with an empty question list
                        # (e.g. a response carrying only AAAA records, or a
                        # truncated/oddly-framed packet). `qd is not None` is
                        # not sufficient — indexing qd raises IndexError.
                        try:
                            qd = p[DNS].qd
                            if qd is not None and len(qd) > 0:
                                dns_qtypes[int(qd.qtype)] += 1
                        except (IndexError, AttributeError, TypeError):
                            proto["DNS_unparsed"] = proto.get("DNS_unparsed", 0) + 1
            elif IPv6 in p:
                proto["IPv6"] += 1
            elif ARP in p:
                proto["ARP"] += 1

    roles = classify_host_role(ip_counts)
    duration = (last_ts - first_ts) if (first_ts and last_ts) else 0

    qtype_names = {
        1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT",
        28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS",
        252: "AXFR", 255: "ANY",
    }

    return {
        "summary": {
            "packets": n,
            "bytes": total_bytes,
            "duration_seconds": round(duration, 1),
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(first_ts)) if first_ts else None,
            "ended_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(last_ts)) if last_ts else None,
            "packets_per_second": round(n / duration, 2) if duration else None,
        },
        "protocols": dict(proto),
        # Counts only, ordered by volume. Which host is which is not recorded.
        "host_profile": {
            "distinct_ip_addresses": len(ip_counts),
            "private_packet_counts_desc": roles["private_hosts"][:10],
            "public_packet_counts_desc": roles["public_hosts"][:10],
        },
        "tcp_destination_ports_top": [
            {"port": p, "packets": c} for p, c in tcp_ports.most_common(12)
        ],
        "udp_destination_ports_top": [
            {"port": p, "packets": c} for p, c in udp_ports.most_common(8)
        ],
        "dns_query_types": {
            qtype_names.get(k, str(k)): v for k, v in dns_qtypes.most_common()
        },
        "busiest_minutes_packet_counts": [c for _, c in buckets.most_common(5)],
        "redaction": {
            "applied": True,
            "removed": [
                "all IP addresses",
                "all MAC addresses",
                "all hostnames (mDNS, DHCP, NetBIOS, TLS SNI)",
                "all DNS query names",
                "all packet payloads",
                "all credential values",
            ],
            "note": (
                "This summary is generated from a real capture and contains "
                "counts only. The capture itself is not distributed."
            ),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Profile a pcap into a redacted JSON summary.")
    ap.add_argument("capture", help="path to .pcap / .pcapng")
    ap.add_argument("--out", default="summary.json", help="output JSON path")
    ap.add_argument("--full", action="store_true", help="also run the findings pass (slower)")
    ap.add_argument("--gateway", default=None, help="router address, used only to count HTTP-to-gateway")
    args = ap.parse_args()

    if not Path(args.capture).is_file():
        sys.exit(f"No such file: {args.capture}")

    print(f"profiling {args.capture} ...", file=sys.stderr)
    out = profile(args.capture)

    if args.full:
        print("running findings pass ...", file=sys.stderr)
        f = analyse_findings(args.capture, gateway_hint=args.gateway)
        out["findings"] = asdict(f)

    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"wrote {args.out}", file=sys.stderr)
    print(
        "NOTE: this summary is redacted. Verify before committing:\n"
        "  grep -nE '[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}' " + args.out,
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
