# 03 — Indicator hunt

This document records what I looked for and what I found. The distinction
matters: a hunt that reports only hits teaches nothing about coverage. Every
technique below is listed whether or not it produced a result.

All inputs are from `findings/summary.json`. The capture was not distributed, so
anyone reproducing this work will get different numbers from their own traffic —
the *method* is the artifact, not the counts.

## Hypothesis set

I started with six hypotheses worth testing against a 41-minute home capture.
Each one has a signature visible in metadata alone, which is what makes the
redacted summary sufficient to test them.

| # | Hypothesis | Signature if true | Result |
|---|---|---|---|
| H1 | Cleartext credentials on the wire | HTTP POST bodies with form fields | **Confirmed** |
| H2 | Beaconing to external C2 | Fixed interval, small packets, one peer | **Not confirmed** |
| H3 | Internal scanning or worm activity | Many SYNs, many destinations, short flows | **Not confirmed** |
| H4 | Exfiltration | Outbound ≫ inbound volume to one peer | **Not confirmed** |
| H5 | Rogue DHCP / ARP spoofing | Duplicate ARP claims, DHCP offers from non-gateway | **Not confirmed** |
| H6 | Name resolution abuse | High ANY/NULL/TXT query rates | **Partial** — ANY only |

## H1 — Cleartext credentials

**Confirmed.** This is the finding of the exercise and it gets its own section
in [04-findings.md](04-findings.md). The metadata alone was enough:

| Measure | Count |
|---|---:|
| `cleartext_cred_events` | 189 |
| `cleartext_cred_classes["password form field"]` | 185 |
| `cleartext_cred_classes["pwd form field"]` | 4 |
| `http_login_posts` | 3 |
| `http_to_gateway` | 189 |

Note the shape rather than the number. 189 credential-bearing HTTP packets, all
189 of them addressed to the gateway. Three of them are POSTs to a login
endpoint; the other 186 carry the field in some other request. A device is
re-authenticating to the router roughly **every 13 seconds** for 41 minutes.

That rate is itself a defect. Either the session is expiring constantly, or the
client is discarding the session cookie and logging in fresh each poll. Either
way, a credential crosses the wire in cleartext ~4.6 times a minute.

## H2 — Beaconing

**Not confirmed.**

Beaconing shows up as regular timing to a stable external peer with a small,
consistent packet size. I looked at three measures:

- **SYN-to-RST ratio.** 30,390 SYNs against 357 RSTs is an 85:1 ratio. A
  scanning worm, a failed rendezvous, or a C2 client failing over would all raise
  RSTs substantially. 357 across 149 addresses is background: closed ports being
  probed by the ephemeral-port churn of normal browsing. Nothing clustering.
- **Frequent peer count.** The findings pass flagged `high_connection_churn_peers`
  = 2. Two peers with many short connections. On a network with a browser, a
  chat client, and a media app, two is unremarkable — this is what connection
  pooling looks like.
- **Public peer concentration.** The top public peer saw 30,071 packets, but the
  next two saw 27,248 and 9,046. A beacon is one peer receiving a steady trickle
  while everything else is quiet. Here three public peers dominate, which is
  consistent with cloud services a household actually uses.

**This is a negative result, not an all-clear.** A beacon at one packet every
60 seconds would be ~41 packets in this window — below the noise floor of a
60 packets/second capture. The capture is too short and too busy to exclude slow
beaconing. What I can say is that nothing was *obvious*.

> This is the honest form of a negative: state the test, state the result, state
> the blind spot. "No beaconing found" without the third part is a claim I cannot
> support.

## H3 — Internal scanning

**Not confirmed.**

Scanning an internal subnet produces a specific shape: many SYNs, spread across
many destination addresses, most unanswered or answered with RST, and short flow
durations. Here:

- 30,390 SYNs — but see H2, they are distributed across 149 addresses with only
  357 resets. Only 1.2% of SYNs were refused outright, which means the
  overwhelming majority reached something that accepted the connection or went
  unanswered without a reset. Scanners sweep closed ports and collect refusals;
  this is connection setup for traffic that is actually flowing.
- 9 local addresses. A scanning host sweeping `/24` would touch 254. The capture
  saw nine.

The interesting artefact here — and the reason I ran this check at all — is that
`non_private_peer_exceeding_gateway` = 3. Three **non-private** addresses
appeared in the capture more than the gateway did. A non-private address on a
home LAN, in volume, is worth explaining. It turned out to be external peers, not
internal devices, but the check was worth making: an internal host with a
public IP is either a misconfiguration or a bridge.

## H4 — Exfiltration

**Not confirmed, and not really testable from this summary.**

Exfiltration needs byte-level directionality — outbound versus inbound per peer.
The redacted summary keeps total bytes (111,602,721) but not per-peer direction,
because per-peer volume plus a peer identity is close to a traffic profile of a
household. I chose not to publish that.

I can say: 111.6 MB over 41 minutes is ~44 kB/s mean throughput, which is
consistent with video and browsing, not with bulk transfer. And the dominant
streams are the four correlated ephemeral-port flows from H2, which are almost
certainly a real-time application. Beyond that, this hypothesis stays open by
design. That is a limitation of the redacted dataset, stated rather than hidden.

## H5 — Rogue DHCP / ARP spoofing

**Not confirmed.**

| Check | Value | Verdict |
|---|---:|---|
| ARP frames | 1,525 | Steady-state |
| ARP frames per host per minute | ~0.4 | Normal cache maintenance |
| DHCP servers observed | 1 | Consistent with one gateway |

1,525 ARP frames over 2,475 seconds is 0.62 ARP frames per second in total —
about 0.07 per host per second. An ARP-spoofing tool (arpspoof, ettercap) sends
gratuitous ARPs continuously — the signature is hundreds to thousands per minute
from a single MAC, claiming to be the gateway. Nothing of that shape appears.

The metadata cannot fully exclude it: I did not publish per-MAC ARP counts,
because MAC-to-behaviour mapping is exactly the kind of thing that makes a
household identifiable. So this is "no evidence of," not "excluded."

## H6 — Name resolution abuse

**Partial.**

| Type | Queries | Assessment |
|---|---:|---|
| A | 689 | Normal |
| PTR | 233 | Elevated — likely reverse-lookup enumeration |
| AAAA | 227 | Normal |
| ANY | 102 | **Anomalous** |
| HTTPS (65) | 88 | Normal for modern clients |
| SRV | 6 | Normal — service discovery |

The 102 ANY queries are covered in [02](02-protocol-inventory.md). To be
precise about why they matter:

ANY is attractive to an attacker for two reasons. It is an **amplification
primitive** — the response can be far larger than the query, so a spoofed-source
ANY flood turns the resolver into a reflector aimed at a third party. And it is an
**enumeration shortcut** — one query returns every record, saving round trips.

Neither use is present here in the volume that would indicate attack. 102 queries
in 41 minutes is ~2.5/minute, which is a client or app doing something specific
and repetitive, not a flood. What I cannot determine is *why*, because the query
names were redacted. I left them redacted deliberately: names are the single most
identifying thing in a capture.

**Practical action regardless of cause:** blocking ANY at the router's DNS
forwarder is a one-line change, costs nothing legitimate in 2025, and removes an
amplification primitive from the network whether or not this particular client is
malicious.

## What the hunt did not cover

Stating this explicitly, because a hunt document that only lists positives reads
like a clean bill of health:

- **TLS content.** 24,665 packets end at encryption. Certificate validation,
  SNI inspection, and JA3/JA3S fingerprinting were not performed.
- **Payload inspection for malware delivery.** No file carving, no hashing of
  extracted objects. The dataset has no payloads.
- **Timing analysis per host.** The summary keeps per-host packet counts but not
  inter-arrival distributions, so periodicity below ~1 minute is invisible.
- **Anything outside the 41 minutes.** Including whatever happened before the
  capture started and after it ended.
- **The other 140 addresses.** 149 IPs appear; nine are local. The external peers
  are counted but not characterised.
