# Wireshark display filters

Every filter below was used during the investigation documented in
[`../analysis/`](../analysis/). They are grouped by the question they answer,
not by protocol, because that is the order you actually need them in.

Two conventions used throughout:

- `<GW>` is the gateway. Substitute the real address locally; never commit it.
- `<TARGET>` is a host under examination.

Filters are **display** filters, not capture filters. Capture first, filter
after — a capture filter discards forever, and the frames you dropped are
usually the ones you end up needing.

---

## 1. Get oriented before filtering

Do not start with a filter. Start with **Statistics → Capture File Properties**
for duration and packet count, then **Statistics → Protocol Hierarchy** for the
distribution. You cannot recognise an anomaly in a distribution you have not
seen.

| Purpose | Filter / action |
|---|---|
| Baseline the file | `Statistics → Capture File Properties` |
| Protocol mix | `Statistics → Protocol Hierarchy` |
| Who talks to whom | `Statistics → Conversations`, sort by packets desc |
| Busiest minute | `Statistics → IO Graph`, 1-minute interval |
| Are endpoints resolvable to names | `View → Name Resolution → Resolve Network Addresses` (off by default; turn it off again before screenshotting) |

**Field ordering trap:** the IO Graph is where the 15.7% SSDP loop becomes
obvious. A single flat line at a constant height is a device on a timer. Traffic
that *varies* is human.

---

## 2. The credential finding

The whole finding came out of three filters. None of them reads a password out
loud — the count is the evidence.

```
# Any HTTP request carrying a credential-looking form field
http.request.method == "POST" and http contains "password="

# All HTTP to the gateway, to see how often re-authentication happens
ip.dst == <GW> and http

# Credential fields in either direction, without printing the value
http contains "password=" or http contains "pwd="
```

To count without displaying payload — use this on any capture you intend to
share:

```
# Count only. Columns: frame.number, ip.src, ip.dst  (NOT tcp.payload)
http.request and tcp contains "password="
```

Then: **File → Export Packet Dissections → As Plain Text**, with only the
`frame.number`, `ip.src`, `ip.dst` and `frame.time` columns enabled. Right-click
any column header to toggle the rest off. The export then contains no payload,
which is what makes it safe to attach to a report.

**The filter that produced the 189 count:**

```
http contains "password=" or http contains "pwd="
```

Applied to the full capture it returned 189 frames, all with
`ip.dst == <GW>`. That single result — one destination, 189 hits — is the
finding. Not the value of the password.

---

## 3. Confirm the transport is actually unsafe

A credential in a form field is only a finding if the request is genuinely
unencrypted. Prove it:

```
# Is anything on 443 actually TLS, or is it plaintext on the TLS port?
tcp.port == 443 and not tls

# The login endpoint, protocol breakdown
ip.dst == <GW> and ip.proto == 6

# Follow the TCP stream and check it is readable (do NOT screenshot)
tcp.stream eq <n>
```

If `Follow → TCP Stream` shows readable text, it is plaintext. If it shows
binary, it is encrypted and there is no finding. This check stops the most
common false positive in credential hunting: `http contains "password="` can
match inside a TLS record by coincidence of bytes.

---

## 4. SSDP / UPnP behaviour

```
# All SSDP
udp.port == 1900

# Announcements only (the 16,993)
ssdp.txn.type == 2 or http.request.method == "NOTIFY"

# Discovery only (the 203)
ssdp.txn.type == 3 or http.request.method == "M-SEARCH"

# Who is announcing, and how often
udp.port == 1900 and ip.src == <TARGET>

# Amplification check: an M-SEARCH sent to a multicast address
udp.port == 1900 and ip.dst == 239.255.255.250 and ssdp.txn.type == 3
```

> Exact field names vary between Wireshark versions. If `ssdp.txn.type` returns
> "not a valid filter", use the HTTP fallback form. Both are given above for
> that reason — check with `Ctrl+/` (display filter expression dialog) rather
> than guessing.

**What the IO Graph looks like for a loop:** select `udp.port == 1900`, set the
interval to 1 second, plot packet count. A conforming device shows spikes at
startup then a low flat line. A looping device shows a flat line near the top of
the axis for the entire capture.

---

## 5. DNS hygiene

```
# ANY queries (the 102)
dns.qry.type == 255

# Query-type distribution — apply, then Statistics → Protocol Hierarchy
dns.flags.response == 0

# PTR (the 233)
dns.qry.type == 12

# Responses with no matching query (resolver misbehaviour or spoofing)
dns.flags.response == 1 and !dns.id

# Large DNS responses — amplification signature
dns.flags.response == 1 and frame.len > 512
```

**Caveat on redacted work:** `dns.qry.name` is the single most identifying field
in a capture. If the output is going anywhere public, filter on
`dns.qry.type` only, and never export the Info column.

---

## 6. Scanning and connection churn

```
# SYN with no completing handshake
tcp.flags.syn == 1 and tcp.flags.ack == 0 and !tcp.analysis.ack

# Every SYN from one host, to count destinations
tcp.flags.syn == 1 and tcp.flags.ack == 0 and ip.src == <TARGET>

# Refusals (closed ports)
tcp.flags.reset == 1

# Half-open attempts (SYN sent, RST returned)
tcp.flags.syn == 1 and tcp.flags.ack == 0
```

Then: **Statistics → Conversations → TCP tab**, sort by packets, and look for a
host with many short-lived streams. Many streams *and* few resets is a busy
application. Many streams *and* many resets is a scanner.

```
# Short-lived streams: fewer than 3 packets each
tcp and tcp.stream and frame.len < 200
```

---

## 7. ARP and LAN integrity

```
# ARP, all
arp

# Gratuitous ARP — an announcement nobody asked for. Spoofing precursor.
arp.opcode == 2 and arp.src.proto_ipv4 == arp.dst.proto_ipv4

# The same IP claimed by more than one MAC (the smoking gun)
arp.duplicate-address-detected
```

`arp.duplicate-address-detected` is a built-in detector. If it fires, **check it
before celebrating** — a legitimate failover or a laptop moving between wired and
wireless will also trigger it. The question is whether the two MACs are ever
active at the same moment.

```
# Which host is claiming the gateway address?
arp.src.proto_ipv4 == <GW>
```

One MAC, steady rate: normal. Two MACs alternating: ARP spoofing in progress.

---

## 8. Attacker-side filters, for exercise captures

For the lab work in [`../../cyberlab`](https://github.com/ovo-coder/cyberlab),
these isolate a specific exploit attempt:

```
# vsftpd 2.3.4 backdoor — the ":)" trigger in the username
ftp contains ":)" or tcp contains ":"

# UnrealIRCd backdoor — the payload follows the IRC PASS
irc.command == "PASS" or irc.command == "USER"

# Samba usermap_script — shell metacharacters in the username field
smb and smb contains "noaccess"

# distcc — a compile request hitting the daemon
tcp.port == 3632 and tcp.len > 0

# Any reverse shell: inbound connection to a high local port
tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.dstport > 1024 and ip.dst == <ATTACKER>
```

None of these fire on the home capture. They are included because a filters
document that only covers one case is a filters document for one case.

---

## 9. Verification before publishing anything

Run these against any exported text before it leaves the machine:

```bash
grep -cE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b'   export.txt   # expect 0
grep -cE '([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}' export.txt   # expect 0
grep -ciE 'pass(word|wd)?='                   export.txt   # expect 0
```

If any returns non-zero, the export contains something it should not. Fix the
column selection and re-export; do not hand-edit.

In Wireshark itself: **Edit → Preferences → Appearance → Columns** and disable
Info, Protocol, and any resolved-name column before taking a screenshot. A
screenshot is an export.
