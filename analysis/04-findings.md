# 04 — Findings

Four findings from a 41-minute capture of my own home network. One is a genuine
security defect and has been remediated. Two are operational problems. One is an
open question I could not close.

Severity here uses the same CVSS v3.1 approach as the
[pentest reports](https://github.com/ovo-coder/pentest-reports) rather than a
made-up scale. But a home network is not a corporate estate, and the honest
environmental score is lower than the base score because the exposure is
different. Both are given.

| # | Finding | Base | Environmental | Status |
|---|---|---:|---:|---|
| 1 | Router admin credential transmitted in cleartext | 7.4 | 5.9 | Mitigated — no config fix exists |
| 2 | UPnP/SSDP unauthenticated by design | 6.5 | 4.3 | Accepted risk |
| 3 | SSDP announcement loop from one device | n/a | n/a | Open |
| 4 | Sustained ANY-type DNS queries — unexplained | n/a | n/a | Open question |

---

## 1. Router admin credential transmitted in cleartext

**Severity:** High base (7.4) / Medium environmental (5.9)
`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
**ATT&CK:** T1040 — Network Sniffing · T1552.001 — Credentials in Files (transit variant)

### What happened

A device on the LAN authenticated to the router's administrative interface over
plain HTTP, repeatedly, for the entire capture window.

| Evidence | Count |
|---|---:|
| HTTP packets carrying a credential form field | 189 |
| — as `password` field | 185 |
| — as `pwd` field | 4 |
| HTTP POSTs to a login endpoint | 3 |
| HTTP packets addressed to the gateway | 189 |

The credential was present in the **body** of the request, not a header, and it
was not hashed or wrapped. In a pcap this reads as a readable ASCII string next
to `password=`. I am not printing it, and I am not printing the surrounding
request, because doing so would be a working router admin password on a public
web page.

### Why this is a defect and not just a configuration choice

This is not "an old device that only speaks HTTP." The router serves HTTPS — the
capture shows 10,092 packets to port 443, and 24,665 TLS packets overall. The
device *can* encrypt. It was configured, or its management UI defaulted, to a
plain-HTTP login endpoint.

That distinction matters for the writeup. An insecure-by-design device has no
fix short of replacement. This one has a fix: turn on HTTPS for the admin UI,
and stop the client from using the HTTP path.

### The rate is a second, separate problem

189 credential-bearing packets in 2,475 seconds is **one every 13 seconds**.

Normal behaviour for a management session is: log in once, hold a session
cookie, poll a status endpoint. Even a badly-behaved client that re-polls a
login-required page should not be *re-sending the password* 4.6 times a minute.

So there are two defects stacked:

1. The credential crosses the wire unencrypted **at all**.
2. It crosses the wire **189 times when once would do**.

The second is what makes the first exploitable in practice. A single login over
HTTP is a narrow window — an attacker needs to be listening at that moment. 189
logins over 41 minutes means anyone with a foothold on the LAN has, on average,
thirteen seconds to wait before the password lands in their buffer.

### Exploitation path, stated so the risk is concrete

Not speculation — this is the standard path, and it is short:

1. Attacker joins the WLAN, or compromises any one device on it (a smart TV, a
   cheap IP camera, a phone with a malicious app).
2. Runs ARP spoofing to position between the client and the gateway. On a
   consumer switch with no dynamic ARP inspection, nothing prevents this.
3. Waits. At 189 events per 41 minutes, the wait is under a minute.
4. Reads the password out of the HTTP body.
5. Logs into the router's admin UI. From there: DNS hijack (redirect any domain
   for every device), firmware replacement, port forwarding, WPS re-enable,
   disabling the firewall.

Step 5 is what makes this High rather than Medium. Router admin access is not a
single-host compromise, it is the whole network — which is why the CVSS vector
carries `C:H/I:H` despite no scope change.

### Remediation

Applied, in this order:

1. **Rotated the router admin password.** This is first because the old one must
   be assumed captured — it is sitting in a file on disk in cleartext regardless
   of what was published.
2. **Attempted to enable HTTPS** — see the correction below. This step is not
   possible on this hardware; the router has no TLS listener at all.
3. **Disabled remote/WAN administration.** It was off; verified off. Admin access
   is LAN-only.
4. **Disabled WPS.** WPS PIN is an 8-digit brute force with a well-known
   weakness (the PIN is validated in two halves, reducing the search space to
   ~11,000). It is not related to the capture finding, but it is the same class
   of "convenience feature that undermines the admin surface."
5. **Checked for rogue port forwards and unknown DHCP reservations** — the
   artefacts an attacker would leave. None found, which is consistent with no
   prior compromise.

**Correction, made after remediation was attempted.** Step 2 above assumed the
router offered an HTTPS admin interface. It does not. Checking directly:

```
$ curl -s -o /dev/null -w "%{http_code}" http://192.168.0.1    # 200
$ curl -s -o /dev/null -w "%{http_code}" https://192.168.0.1   # 000
$ (exec 3<>/dev/tcp/192.168.0.1/443)                           # Connection refused
```

TCP 443 is closed. The device is a Tenda router whose web server identifies itself
as `Http Server` and which redirects `/` → `/main.html` → `/login.html`, all over
plain HTTP, with no TLS listener to redirect to. So there is no setting to turn on.

That changes the finding materially, and in an honest direction: this is closer to
the **insecure-by-design** class than to the misconfiguration class. The base score
stays 7.4 — the credential is exposed either way. What changes is the remediation:
there is no configuration fix, only compensating controls.

Compensating controls applied:

- The router password is a long unique passphrase, **not reused anywhere else**,
  so a captured credential is not a skeleton key.
- No remote or WAN administration, verified off.
- The admin page is never opened over a network I do not control. On public Wi-Fi,
  an HTTP admin session to a private address is a credential handed to whoever is
  on that network.
- The client that re-authenticated 189 times in 41 minutes has been stopped —
  whatever was driving the loop no longer sends the password on a timer.

**This is what a real engagement looks like.** I wrote a remediation step, it
turned out to be unavailable on the hardware, and the correct response was to say
so and document the compensating controls rather than leave a fix on the page that
nobody applied. The residual risk is a delivery mechanism I do not control: any
device that can ARP-spoof this LAN can still capture the credential. Segmentation
(admin interface on an isolated VLAN, or management restricted to one address) is
the right control and this hardware does not offer it.

### Why "Medium environmental" and not High

The base score assumes an attacker who can observe the traffic. On a home LAN,
that attacker must first be *on* the LAN — physically proximate, or holding a
compromised device. That is a real prerequisite, and CVSS's `AV:A` (adjacent)
already prices it in. The environmental score drops further because the loss of
confidentiality is bounded to one household rather than an organisation with
data subjects and regulatory exposure.

I am giving both numbers because the argument over which one is "right" is the
interesting part. The base score is what a scanner would print. The
environmental score is what the risk actually is. A report that gives only one is
either alarmist or complacent.

---

## 2. UPnP/SSDP unauthenticated by design

**Severity:** Medium base (6.5) / Low-Medium environmental (4.3)
`AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N`
**ATT&CK:** T1200 — Hardware Additions (adjacent device) · T1542 — Pre-OS Boot (firmware path)

### The issue

| Measure | Count |
|---|---:|
| SSDP packets total (port 1900) | 17,196 |
| — NOTIFY (announcements) | 16,993 |
| — M-SEARCH (discovery) | 203 |
| mDNS packets (port 5353) | 676 |

UPnP exists so devices can find each other without configuration. It has no
authentication, no authorization, and no integrity protection. Any device on the
LAN can:

- **Describe itself as the internet gateway.** Respond to an M-SEARCH for
  `InternetGatewayDevice` with its own description URL, and clients that trust
  the first answer will send their port-mapping requests to the attacker.
- **Request a port mapping.** The WANIPConnection service accepts
  `AddPortMapping` from any LAN host. This is the mechanism behind most
  router-hijack malware: open a port, expose an internal service to the internet,
  no credentials involved.
- **Enumerate the household.** The 16,993 NOTIFY packets in this capture are a
  complete, continuously-refreshed inventory of every UPnP device on the network,
  including model names and firmware versions.

This is not a bug in a product. It is the protocol. That is why the finding is
recorded as **accepted risk** rather than something to be fixed: the fix is not
available from inside UPnP.

### What I did about it

- **Disabled UPnP on the router's WAN side.** This is the specific setting that
  makes `AddPortMapping` reachable from outside, and it is the one that matters.
  NAT-PMP and PCP disabled at the same time — they are the same capability under
  different names.
- **Left UPnP on for the LAN.** Deliberate. Turning it off entirely breaks
  casting, and the LAN-side risk is bounded by "you are already on the network."
  Cutting it off would have been security theatre at the cost of function.
- **Will not open any port forward manually.** The reason to disable WAN UPnP is
  to make port exposure a conscious act.

**Residual risk, stated:** 17,196 SSDP packets remain, and any device that joins
the WLAN can still enumerate and impersonate. The mitigation is network
segmentation (guest VLAN, IoT VLAN with client isolation) which the hardware does
partially support and which is not currently configured.

### Why this is Medium and not High

`I:H` because a rogue port mapping exposes internal services to the internet —
that is a high integrity impact on network boundary control. `C:L` because the
information exposed is device models and addresses, not content. `AV:A` because
it requires LAN presence. No scope change: the attacker gains control of a
network function, not of the hosts behind it.

---

## 3. SSDP announcement loop from one device

**Severity:** n/a — operational, not a vulnerability

### The observation

16,993 SSDP NOTIFY packets in 2,475 seconds from what the distribution shows is
overwhelmingly a single device. That is **6.87 announcements per second**, or
roughly one every 146 milliseconds.

UPnP's own specification suggests re-announcing on the order of minutes, not
milliseconds. A conforming device sends a burst on startup and then settles into
a slow refresh. This one never settles.

### Consequences

- **15.7% of all packets in the capture** are this device repeating itself.
- Every other device on the LAN must receive and parse those multicasts, waking
  from power-save each time. On battery-powered devices this is measurable drain.
- WLAN airtime is shared. Multicast is sent at the lowest basic rate, so these
  frames occupy the channel far longer than their size suggests.
- Log noise: any future investigation of this network starts with 17,000 packets
  that mean nothing.

### What I did

Identified the device from its announcement pattern and rebooted it — the loop is
almost certainly a firmware bug in its discovery daemon. If it recurs, the device
gets isolated on a VLAN or UPnP is disabled for it specifically.

**Why this is in a security document at all:** because a network where 15% of
traffic is unexplained chatter is a network where an anomaly is hard to see. The
detection value of "unusual traffic volume" is destroyed by a baseline this
noisy. Fixing it is a prerequisite for being able to detect anything else.

---

## 4. Open question — 102 ANY-type DNS queries

**Severity:** unrated. Not enough evidence.

| DNS type | Queries |
|---|---:|
| A | 689 |
| PTR | 233 |
| AAAA | 227 |
| **ANY** | **102** |
| HTTPS / SVCB (65) | 88 |
| SRV | 6 |

ANY is a legacy type that asks for every record a resolver holds for a name. It
was largely deprecated by RFC 8482 because it is a DNS amplification primitive and
because nobody legitimately needs it. Browsers do not send it. Operating system
resolvers do not send it.

102 of them in 41 minutes is 2.5 per minute, sustained. That is a *pattern*, not
a flood — it does not look like an attack in progress. It looks like one specific
client doing one specific thing on a timer.

### Why it is not a finding

I could not determine the cause, and the reason is by design: the query names
were redacted before publishing. Query names are the most identifying data in a
capture — they are a list of what a household read, shopped for, and searched.
That redaction was correct, and it costs me the ability to close this question.

The honest entry is therefore: **observed, quantified, unexplained, not
attributed.** Writing it up as "possible DNS tunnelling" would be inventing a
conclusion from a count.

### Action taken regardless of cause

Blocked ANY at the router's DNS forwarder. There is no legitimate 2025 use case
on a home network, the change costs nothing, and it removes the amplification
primitive whether or not this particular client is benign. If the queries stop,
that identifies the client; if they continue and fail, that also identifies it.

### What would close it

A second capture with query names retained locally (not published), correlated
against device by source MAC. That is an hour of work on data I already have, and
it is on the list — but the point of this repository is the method, and the method
here is "state the gap."

---

## Summary of what this exercise actually demonstrates

Reading back over the four findings, the pattern is:

- One real defect, found because the metadata was enough — I did not need
  payload contents to count 189 credential packets aimed at the gateway. **The
  count was the finding.**
- One protocol-level risk that cannot be fixed, only bounded.
- One operational fault that degrades the network's detectability.
- One genuine unknown, left as an unknown.

The one thing I did not do is dress up the unknowns as findings. Finding 4 stays
unrated because rating it would require evidence I do not have, and a portfolio
that inflates its findings is worth less than one that admits its limits.
