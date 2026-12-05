#!/usr/bin/env python3
"""
dns_profile.py — count DNS query types and flag ANY/NULL usage.

Why this exists separately from pcap_stats.py:
    ANY and NULL queries are worth knowing about on their own. ANY is a DNS
    amplification primitive; a resolver that still answers it is a reflector
    waiting to be aimed at someone. You do not need query names to detect
    that -- only the type distribution, which is not identifying.

    So this tool reads the capture, writes a type histogram, and prints
    nothing else. It is safe to run before any redaction step.

Usage:
    python dns_profile.py capture.pcapng
    python dns_profile.py capture.pcapng --json out.json

Requires: scapy  (pip install scapy)

Author: Lennox Nyemba
Licence: MIT
"""

from __future__ import annotations

import argparse
import collections
import json
import sys

try:
    from scapy.all import PcapReader, IP, IPv6, UDP, TCP, DNS
except ImportError:
    sys.exit("scapy not installed.  pip install scapy")

# IANA/RFC 1035 types we care about. Numbers not listed are printed raw.
QTYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 43: "DS",
    46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS",
    252: "AXFR", 255: "ANY", 256: "URI",
}

# Types an ordinary client should not be sending. Not proof of anything,
# but each one has a legitimate reason to be absent.
SUSPICIOUS = {255: "ANY — amplification primitive, deprecated by RFC 8482",
              10: "NULL — obsolete, no legitimate modern use",
              252: "AXFR — full zone transfer, should be refused by any resolver"}


def profile(path: str) -> dict:
    qtypes: collections.Counter = collections.Counter()
    rtypes: collections.Counter = collections.Counter()
    total_dns = 0
    malformed = 0
    largest_response = 0

    with PcapReader(path) as reader:
        for p in reader:
            if not p.haslayer(DNS):
                continue
            total_dns += 1
            dns = p[DNS]

            if dns.qr == 0:                      # query
                try:
                    qd = dns.qd
                    if qd is None or len(qd) == 0:
                        malformed += 1
                        continue
                    qtypes[int(qd.qtype)] += 1
                except (IndexError, AttributeError, TypeError):
                    malformed += 1
            else:                                 # response
                try:
                    rr = dns.an
                    if rr is not None and len(rr) > 0:
                        rtypes[int(rr[0].type)] += 1
                    largest_response = max(largest_response, len(p))
                except (IndexError, AttributeError, TypeError):
                    malformed += 1

    def named(counter):
        return {QTYPE_NAMES.get(k, f"type-{k}"): v
                for k, v in sorted(counter.items(), key=lambda kv: -kv[1])}

    return {
        "dns_packets": total_dns,
        "queries": sum(qtypes.values()),
        "responses": sum(rtypes.values()),
        "unparsed": malformed,
        "query_types": named(qtypes),
        "answer_types": named(rtypes),
        "largest_response_bytes": largest_response,
        "flags": [
            {"type": QTYPE_NAMES.get(t, f"type-{t}"), "count": qtypes[t], "why": why}
            for t, why in SUSPICIOUS.items() if qtypes.get(t)
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture", help="pcap or pcapng file")
    ap.add_argument("--json", metavar="PATH", help="write result as JSON")
    args = ap.parse_args()

    result = profile(args.capture)

    print(f"DNS packets ...... {result['dns_packets']:,}")
    print(f"  queries ........ {result['queries']:,}")
    print(f"  responses ...... {result['responses']:,}")
    print(f"  unparsed ....... {result['unparsed']:,}")
    print(f"largest response . {result['largest_response_bytes']} bytes")
    print()
    print("query types:")
    for name, n in result["query_types"].items():
        print(f"  {name:<10} {n:>8,}")

    if result["flags"]:
        print()
        print("worth a look:")
        for f in result["flags"]:
            print(f"  {f['type']:<6} {f['count']:>6,}  {f['why']}")
    else:
        print()
        print("no ANY/NULL/AXFR queries. nothing to flag.")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print(f"\nwritten to {args.json}")
        print("note: this file contains query TYPES only, never query names.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
