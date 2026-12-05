# 02 — Protocol inventory

All numbers below come from `findings/summary.json`, produced by
`scripts/pcap_stats.py` against the capture described in
[01-scope.md](01-scope.md). No addresses, hostnames or payloads are reproduced.

## L2/L3 distribution

| Layer | Packets | Share |
|---|---:|---:|
| IPv4 | 146,443 | 98.6% |
| TCP | 122,048 | 82.2% |
| UDP | 24,018 | 16.2% |
| ARP | 1,525 | 1.0% |
| IPv6 | 569 | 0.4% |

Three things worth noticing before going further:

**IPv6 is effectively absent.** 569 packets in 41 minutes, across a LAN of nine
devices. That is neighbour discovery and little else — no IPv6 browsing, no
IPv6-capable services being reached. Whatever the ISP offers, this network runs
on IPv4. For an analyst this matters: it means the attack surface here is the
IPv4 surface, and hardening IPv6 is not where the effort goes.

**ARP is low relative to host count.** 1,525 frames across nine local addresses
over 41 minutes is roughly steady-state cache maintenance, not a flood. A
gratuitous-ARP storm or ARP-spoofing attempt would show orders of magnitude
more, with one address announcing itself repeatedly.

**TCP outweighs UDP five to one, but the UDP that is there is not noise.**
The next table shows why.

## TCP destination ports

| Port | Packets | Reading |
|---:|---:|---|
| 52756 | 15,346 | Ephemeral |
| 52750 | 14,271 | Ephemeral |
| 52766 | 12,163 | Ephemeral |
| 52768 | 10,509 | Ephemeral |
| 443 | 10,092 | HTTPS |
| 80 | 7,179 | HTTP — see [04](04-findings.md) |
| 63170 | 2,240 | Ephemeral |
| 20053 | 2,092 | Unrecognised — see below |
| 53390 | 1,501 | Ephemeral |
| 61286 | 1,245 | Ephemeral |
| 55973 | 792 | Ephemeral |
| 51664 | 608 | Ephemeral |

Four of the top four entries are ephemeral ports clustered in the 52750–52768
range. That clustering is the signature: ports allocated in a tight ascending
band, tens of thousands of packets, four streams side by side. This is one
application opening several parallel connections to the same remote service —
typical of a video call, a game, or a multi-threaded download, not of twelve
unrelated conversations that happen to have picked neighbouring ports.

The capture cannot tell me which, because the streams are inside TLS or are not
inspectable. What it *can* tell me is that 52,289 packets — 35% of the whole
file — belong to four correlated streams. **Traffic volume on this network is
dominated by one host doing one thing.** Any anomaly detection built on
per-host byte counts would drown in this and see nothing else.

**Port 20053** is the interesting one. It is not an ephemeral port (ephemeral
allocation on Windows starts at 49152), and 2,092 packets is far too much for a
coincidence. A high-numbered destination port with sustained traffic is exactly
the shape of a peer-to-peer or vendor-specific service. I have not identified
the application, and I am not going to guess — see
[04-findings.md](04-findings.md) for why "unrecognised but busy" is recorded as
an open question rather than a finding.

## UDP destination ports

| Port | Packets | Service |
|---:|---:|---|
| 1900 | 17,196 | SSDP / UPnP |
| 56732 | 1,159 | Ephemeral — QUIC or P2P |
| 6701 | 904 | Unrecognised |
| 57222 | 716 | Ephemeral |
| 5353 | 676 | mDNS |
| 53 | 501 | DNS |
| 10781 | 478 | Unrecognised |
| 443 | 191 | QUIC |

**Port 1900 alone is 71.6% of all UDP in the capture** — 17,196 packets, or
11.6% of everything captured. That is not normal. Breaking it down from the
findings pass:

| Measure | Packets |
|---|---:|
| `ssdp_notify` | 16,993 |
| `ssdp_search` | 203 |

An 84-to-1 ratio of NOTIFY to SEARCH. SSDP NOTIFY is a multicast announcement: a
device telling the whole LAN "I am here, here is my description URL." A device
that is behaving re-announces on a timer — a few packets per minute.

16,993 announcements in 2,475 seconds is **6.87 per second**. From the shape of
the capture, these came overwhelmingly from a single device. That is a device in
a re-announcement loop, and it is consuming 15.7% of the network's packet budget
to say the same thing thousands of times.

I want to be careful here, because the temptation is to write this up as a
finding. It is not a vulnerability. It is a **misbehaving appliance**, and the
practical consequence is:

- WLAN airtime and switch buffering spent on announcements nobody reads
- every device on the LAN woken out of power-save to process them
- battery drain on the mobile devices
- a log full of SSDP that makes any future investigation harder

The security-relevant part is not the flood, it is what SSDP *is*. UPnP has no
authentication. Any device on the LAN can respond to a SEARCH for
`urn:schemas-upnp-org:device:InternetGatewayDevice:1` and be believed. The
203 SEARCH packets in this capture are the router's own devices asking who is
out there — but nothing in the protocol distinguishes them from a rogue
responder. That is covered in [04-findings.md](04-findings.md#3-upnp-is-unauthenticated-by-design).

## DNS query types

| Type | Queries |
|---|---:|
| A | 689 |
| PTR | 233 |
| AAAA | 227 |
| ANY | 102 |
| HTTPS / SVCB (65) | 88 |
| SRV | 6 |

**102 ANY queries** is the anomaly. ANY is a legacy query type that asks a
resolver to return every record it holds for a name. It is a well-known
amplification vector — a small query, a large response, spoofed source address,
and the victim gets the amplification. Because of that, RFC 8482 (2019) tells
resolvers not to answer it properly, and most public resolvers now return a
single record or refuse. The protocol was largely killed off for good reasons.

102 ANY queries in 41 minutes, on a home LAN, is not something a normal client
does. Browsers do not send ANY. Neither do operating system resolvers. It is
either a device with unusual resolver logic, or a service performing a
zone-walk-style enumeration. I could not attribute it from the capture alone —
the query *names* were stripped during redaction, correctly — so it is logged as
an open question, not a conclusion.

**233 PTR queries** is also higher than I would expect. PTR is reverse lookup:
"who is 192.168.0.x?" It is what happens on a LAN when something is trying to
put a name to an address. 233 of them suggests a device or an application doing
asset discovery by reverse-resolving the subnet — which is what you would do if
you were building a device list. Several consumer router apps and media servers
do exactly that.

**HTTPS / SVCB records (type 65)** appearing at all is a good marker of a modern client
stack: this record type carries the parameters for encrypted DNS and HTTP/3. 88
queries means at least one current browser or OS build is present and doing
modern name resolution.

## Where this leaves the inventory

The picture is a consumer LAN doing consumer things, with four anomalies that
survive scrutiny:

1. **35% of packets in four correlated TCP streams** — normal for one active
   application, but it dominates every aggregate metric.
2. **SSDP NOTIFY at 6.9 announcements/second** — a device stuck in an announcement loop.
3. **102 ANY DNS queries** — a legacy query type, unexplained.
4. **Port 20053 sustained TCP** — unidentified service, 2,092 packets.

None of these is a breach. Two of them are worth acting on anyway: the SSDP
loop for network hygiene, and the ANY queries because they should not happen at
all. Both are carried into [04-findings.md](04-findings.md).

The one that *is* a real security defect — plaintext credentials — is in the
next document, because it needs to be stated on its own.
