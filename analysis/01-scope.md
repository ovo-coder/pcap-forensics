# 01 — Scope and handling

## What was captured

| Field | Value |
|---|---|
| File | `Home traffic network.pcapng` |
| Size | 111.6 MB (116,627,136 bytes) |
| Packets | 148,537 |
| Capture window | 2025-12-23 23:54:04 → 2025-12-24 00:35:19 (local, UTC+8) |
| Duration | 41 min 15 s |
| Mean rate | 60.0 packets/second |
| Interface | Single host, promiscuous capture on a home LAN |
| Subnet | `192.168.0.0/24` |
| Hosts observed | 9 distinct local addresses, 149 IPs including external peers |

Capture tool: Wireshark. Original purpose: a course exercise on filtering packet
data. The analysis below is my own work, done afterwards.

## What this document is, and is not

It is an **investigation of my own home network**, undertaken to practise traffic
analysis on data that is genuinely mine.

It is not a scan, not an intrusion attempt, and not a report about anyone else's
systems. Every host in the capture is a device in my household or a service we
chose to talk to.

## Handling decision: the capture is not published

The capture contains, in cleartext:

- a **router administrator password**, sent 185 times in the body of
  `POST /login/Auth` over plain HTTP
- the **names of household devices**, broadcast constantly over mDNS
- every **MAC address** on the LAN
- a complete **internal IP inventory**
- the **browsing hostnames** of everyone using the network for 41 minutes

Publishing it, in whole or "sanitised", would leak a working credential and map my
home network. There is no version of the file that is safe to commit.

So the repository ships **analysis, not packets**. The tool that produced the
numbers (`scripts/pcap_stats.py`) writes counts and categories only — no
addresses, no names, no payloads. Its output (`findings/summary.json`) has been
audited for leaks and is what the rest of these documents cite.

This is the same decision a professional would make with a client capture, and it
is worth stating plainly rather than quietly omitting the file.

## Redaction verification

Every claim in this set of documents traces to `summary.json`. That file was
checked before committing:

```bash
grep -cE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b'  findings/summary.json   # 0
grep -cE '([0-9a-f]{2}:){5}[0-9a-f]{2}'     findings/summary.json   # 0
grep -ciE 'pan\.baidu|googlecast|airplay|msftncsi' findings/summary.json  # 0
```

All three return zero. The tool also prints this reminder on every run.

## Limits of the capture

A 41-minute single-point capture is a sample, not a survey. Specifically:

- **One vantage point.** Traffic between two LAN hosts that did not cross the
  capturing interface is invisible. Some lateral traffic is certainly missing.
- **One time window.** 23:54–00:35 is late evening. Daytime traffic, backups, and
  update cycles are absent.
- **Promiscuous mode only helps on a hub or a mirrored port.** On a switched
  network, unicast frames not addressed to the capturing host were never seen.
  This is why the host inventory is smaller than the device list suggests.
- **Encrypted traffic is opaque.** 24,665 packets are TLS. Their content is not
  assessed; only their destinations and timing.
- **No packet loss measurement.** If frames were dropped during capture, the
  counts understate reality by an unknown amount.

Any conclusion below is bounded by these.
