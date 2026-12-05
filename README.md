# pcap-forensics

A 41-minute packet capture of my own home network, analysed properly, with the
capture itself deliberately not published.

The dataset is real. The numbers are real. What is missing is on purpose: the
capture contains a working router administrator password transmitted in
cleartext 189 times, the names of every device in my household, every MAC
address on the LAN, and a 41-minute record of every domain everyone in the house
resolved. None of that is publishable.

So this repository ships **the investigation, not the packets**.

---

## What is here

```
pcap-forensics/
├── analysis/
│   ├── 01-scope.md              what was captured, what it can't tell you,
│   │                            and the handling decision
│   ├── 02-protocol-inventory.md layer distribution, port analysis,
│   │                            DNS type breakdown
│   ├── 03-ioc-hunt.md           six hypotheses, tested, with the negative
│   │                            results kept in
│   └── 04-findings.md           four findings, two rated, one accepted,
│                                one left open
├── scripts/
│   ├── pcap_stats.py            profiles a capture to redacted JSON
│   ├── dns_profile.py           DNS type histogram + ANY/NULL detection
│   └── leakcheck.sh             blocks a commit if anything identifying
│                                has slipped into the repo
├── queries/
│   └── wireshark-filters.md     every display filter used, by question
└── findings/
    └── summary.json             the audited, publishable output
```

Read in order. `01` establishes what the capture cannot support; every claim
after it is bounded by that.

---

## The finding

**A router admin password crossed the LAN in cleartext 189 times in 41 minutes.**

| Evidence | Count |
|---|---:|
| HTTP packets carrying a credential form field | 189 |
| — as a `password` field | 185 |
| — as a `pwd` field | 4 |
| HTTP POSTs to a login endpoint | 3 |
| HTTP packets addressed to the gateway | 189 |

Two defects stacked:

1. The credential crossed the wire **unencrypted at all**, on a router that
   serves HTTPS and was not being used over it.
2. It crossed **189 times when once would do** — one login every 13 seconds,
   which means an attacker with LAN presence waits under a minute, not until the
   next time someone opens the admin page.

Rated **7.4 base / 5.9 environmental**, `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`.
Base is what a scanner would print. Environmental is what the risk actually was.
Both are in [`04-findings.md`](analysis/04-findings.md) with the argument for
each.

Remediated as far as the hardware allows, which is less far than I first wrote.
**The router has no HTTPS admin interface at all** — TCP 443 refuses connections,
the web UI is plain HTTP end to end. So there was no setting to turn on, and this
is closer to insecure-by-design than to a misconfiguration.

What was done instead: password rotated to a unique passphrase not reused
anywhere, WAN administration verified off, WPS disabled, rogue port forwards and
unknown DHCP reservations checked and none found, and the client that kept
re-authenticating on a timer stopped.

What remains: any device that can ARP-spoof this LAN can still capture the
credential on the next login. Segmentation is the right control and consumer
hardware does not offer it. Recorded, not dropped.

---

## The three findings that are not the headline

Worth listing, because a report with one finding and no context reads like the
analyst only looked for one thing.

**UPnP/SSDP is unauthenticated and cannot be fixed from inside.** 17,196 SSDP
packets, and any host on the LAN can answer an M-SEARCH claiming to be the
internet gateway, or issue `AddPortMapping` and expose an internal service to the
internet with no credentials. WAN-side UPnP is disabled; LAN-side kept, because
turning it off breaks casting and the LAN risk is bounded by "you are already on
the network." Accepted risk, 6.5 / 4.3.

**One device is stuck in an SSDP announcement loop.** 16,993 NOTIFY packets,
**6.87 per second**, 11.6% of everything captured, from a single appliance.
Not a vulnerability — but a network where 11.6% of traffic is one device
repeating itself is a network where "unusual volume" has stopped being a usable
detection signal. Fixed by rebooting the device; isolated if it recurs.

**102 ANY-type DNS queries, unexplained.** ANY is a legacy amplification
primitive, deprecated by RFC 8482. 2.5 per minute, sustained, is a pattern, not
an attack. I could not attribute it because I redacted the query names —
correctly, since query names are a list of what a household read and searched
for. Rather than invent a conclusion from a count, it is recorded as an open
question and ANY is now blocked at the router's forwarder. Left **unrated**.

---

## The tooling

`pcap_stats.py` exists to make a capture publishable. It writes counts, protocol
distributions and finding *classes* — never an address, a hostname, a MAC, or a
payload. That constraint is why the analysis could be shown at all.

```bash
python scripts/pcap_stats.py capture.pcapng --out summary.json --full
python scripts/dns_profile.py capture.pcapng
```

```json
"findings": {
  "cleartext_cred_events": 189,
  "cleartext_cred_classes": {"password form field": 185, "pwd form field": 4},
  "http_login_posts": 3,
  "http_to_gateway": 189,
  "ssdp_notify": 16993,
  "ssdp_search": 203,
  "tcp_syn": 30390,
  "tcp_rst": 357,
  "high_connection_churn_peers": 2,
  "non_private_peer_exceeding_gateway": 3
}
```

That is the entire evidence base for the finding. Note what it does *not*
contain: the password. **The count was the finding.** An analyst does not need to
read a credential to prove it crossed the wire unencrypted — they need to count
the packets that carried one, and check that the transport was plaintext.

**A design note that matters:** the tool records host indices, not addresses.
`classify_host_role()` sorts hosts by packet volume and emits only the counts, in
descending order. A reader learns "one host accounted for 86% of traffic" without
learning that the host is called `BENJAMIN` and has a particular MAC. That is the
compromise that makes the summary safe to commit.

---

## Verification before anything is published

Every claim in `analysis/` traces to `findings/summary.json`. That file was
checked before committing, and the check is a command rather than a habit:

```bash
./scripts/leakcheck.sh          # exits 1 if anything identifying is present
```

It runs five checks — no capture file tracked, no addresses or credentials in
JSON, no script that serialises payloads, no hardcoded private-network literal,
no device name or credential quoted in the documents.

```
1. capture files must not be committed
  pass  no .pcap / .pcapng tracked by git
2. JSON outputs must contain counts only
  pass  findings/summary.json
3. analysis scripts must not serialise payloads or identities
  pass  scripts/dns_profile.py
  pass  scripts/leakcheck.sh
  pass  scripts/pcap_stats.py
4. no real-network literals in scripts
  pass  no script assumes a specific network
5. documents must not name real devices or quote credentials
  pass  no device names or credential values in documents
──────────────────────────────────────────────
CLEAN — 4 file(s) checked. Safe to commit.
```

I tested it the way you should test any check that says "clean": by planting a
leak and confirming it fails.

```
$ echo '{"peer": "192.168.0.42", "pw": "password=SuperSecret123"}' > trap/summary.json
$ ./scripts/leakcheck.sh
  FAIL  trap/summary.json — 2 identifying match(es)
BLOCKED — 1 failure(s). Do not commit.
```

A checker that has never failed is a checker nobody has verified. The underlying
one-liners are still in [`01-scope.md`](analysis/01-scope.md), for running by hand
against a file that has just been regenerated.

---

## What this exercise is honest about

The most useful part of the writeup is in [`03-ioc-hunt.md`](analysis/03-ioc-hunt.md):
six hypotheses, one confirmed, four negative, one partial.

The negatives are kept in because a hunt that reports only hits teaches nothing
about coverage. But each negative is stated with its blind spot:

> **H2 — Beaconing: not confirmed.** A beacon at one packet every 60 seconds
> would be ~41 packets in this window — below the noise floor of a 60 packets/
> second capture. The capture is too short and too busy to exclude slow
> beaconing. What I can say is that nothing was obvious.

"No beaconing found" without that third sentence is a claim I cannot support.

The same applies to scope. [`01-scope.md`](analysis/01-scope.md) lists five
limits — one vantage point, one time window, switched-network blindness, TLS
opacity, unmeasured packet loss — and every conclusion after it is bounded by
them. A 41-minute single-point capture is a sample, not a survey.

---

## Related work

- **[pentest-reports](https://github.com/ovo-coder/pentest-reports)** — five
  written assessment reports against Metasploitable 2, with CVSS vectors and
  ATT&CK mapping. Same reporting discipline, different evidence.
- **[cyberlab](https://github.com/ovo-coder/cyberlab)** — the isolated lab those
  assessments ran in, including an isolation check that fails closed and has no
  override flag.

---

## Licence

MIT for the code. The analysis documents are my own work and may be quoted with
attribution. There is no capture file to license, by design.

*Lennox Nyemba*
