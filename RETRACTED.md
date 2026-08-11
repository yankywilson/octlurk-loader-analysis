# Retracted Hypotheses

Seven candidate findings were developed during this research and then **discarded after testing**.
They are published so that nobody re-derives them, and so the reasoning is auditable.

**The common failure mode was the same in every case: a pattern was observed and treated as
significant without first measuring how common it is.** A single control query — *how many hosts
share this?* — would have caught each one.

---

## R-1 · TCP port 64980 as a C2 fingerprint

**Claimed.** LurkProxy listens on a hardcoded port 64980 with TLS, so internet-wide scanning for
that port should surface actor infrastructure.

**Refuted.** FOFA `port="64980"` returns 122 results across 120 IPs, dominated by unrelated ssh,
ftp, vnc, and http services. A 65-host sample is almost entirely Alibaba and China Unicom Beijing;
`211.154.222.0/24` alone accounts for roughly 20 hosts. It is a provider using high ports.

**Status: EXCLUDED.**

---

## R-2 · A three-host "LurkProxy cluster"

**Claimed.** `193.119.22.109`, `193.119.13.203`, and `128.14.160.35` share a TLS certificate, a
JARM hash, and a distinctive openresty 403 banner — assessed as one operator.

**Refuted.** Base-rate check:

| Query | Result |
|---|---|
| `jarm="07d19d1ad21d21d07c42d43d0000003…"` | **5,850,123 results — 37,711 unique IPs** |
| `banner="Deny-Reason: hotload rechange"` | **4,514,521 results — 512,965 unique IPs** |

Hosts returned include `vd4.bdstatic.com` (Baidu's static CDN). The banner is a **default 403 from a
Chinese CDN/WAF stack** running on roughly half a million hosts.

**Status: EXCLUDED.** All three IPs, the cert `475c9302dc42b2751db9edcac3b74891`, and the JARM.

---

## R-3 · A sixteen-month infrastructure rotation pattern

**Claimed.** `nvwdvpzb.zone.id` and `vxbydp.zone.id` migrate through an identical sequence of five
IPs in lockstep — assessed as automated actor rotation.

**Refuted.** The `zone.id` **apex** resolves to the same IPs, and it moves **first**:

| IP | apex | `nvwdvpzb` | `vxbydp` |
|---|---|---|---|
| `107.174.11.44` | **2025-03-12** | 2025-06-23 | 2025-06-24 |
| `152.42.160.213` | **2025-07-16** | 2025-07-18 | 2025-07-17 |
| `216.176.239.254` | **2026-07-11 05:53** | 2026-07-11 18:02 | 2026-07-14 |

It is a DDNS provider changing its own hosting, with the default record propagating to parked names.

**Status: EXCLUDED** — `107.174.11.44`, `152.42.160.213`, `163.61.44.62`, `216.176.239.254`.

**Partially retained:** the initial `45.32.152.50` and `45.77.136.228` assignments are genuine actor
overrides — neither appears in the apex history. See [`IOCs.md`](IOCs.md).

---

## R-4 · `gx1.org` as an actor apex

**Claimed.** `sv4.gx1.org` and `2vs.gx1.org` are the current CNAME targets for two actor names, so
`gx1.org` is actor-controlled redirection infrastructure.

**Refuted.** Same root cause as R-3 — the CNAME chain (`mip.zone.id` → `vip.zone.id` →
`onidel.zone.id` → `sv4.gx1.org` → `2vs.gx1.org`) is the zone.id provider's own node sequence.
Onidel is a real hosting company.

**Status: EXCLUDED.**

---

## R-5 · Shared HASSH as an operator fingerprint

**Claimed.** `45.77.136.228` and `45.32.152.50` both present HASSH
`41ff3ecd1458b0bf86e1b4891636213e`.

**Refuted.** That is the default HASSH for OpenSSH 8.9p1 on Ubuntu 22.04 — millions of hosts. It
means "both are stock Ubuntu," nothing more.

**Retained as a negative result:** the two SSH host keys **differ**
(`78:39:b5:1c…` vs `53:42:19:f6…`), which rules out disk-image cloning across the two hosts.

**Status: EXCLUDED.**

---

## R-6 · `blsougs.com` as an actor domain

**Claimed.** Appeared in a public VirusTotal collection alongside confirmed OctLurk indicators.

**Refuted.** Verisign returns `No match for BLSOUGS.COM`. No DNS history, no CT records, no
delegation. It is a **transcription error** for `blsouqs.com` (q → g), which does exist.

**Status: EXCLUDED.** The Q-spelling is retained and profiled in [`IOCs.md`](IOCs.md).

---

## R-7 · `45.138.157.165` as dedicated C2

**Claimed** *(by Kaspersky, not by this research)* — published as an OctLurk C2.

**Qualified.** The address concurrently hosted `feikuai.tv` and `feikuai.in` from March 2025 to
January 2026. Those domains carry NetEase 163 SPF records, a Google Search Console verification TXT,
and a six-year hosting history across Alibaba, Tencent, Linode, Hostinger, and xTom.

**Status: NOT AN IP-LEVEL INDICATOR.** The FQDN `dns.multitoconference.com` remains valid. Blocking
the IP would affect unrelated traffic.

---

## What was learned

1. **Measure the base rate before pivoting.** A JARM, a cert, a banner, and a HASSH all looked
   distinctive and were shared by tens of thousands to millions of hosts.
2. **Check the parent zone before attributing a subdomain's movement.** R-3 and R-4 were one query
   from being caught.
3. **Shared infrastructure produces convincing false clusters.** This actor rents commodity VPS and
   free DDNS, so nearly every pivot lands in a multi-tenant population.
4. **The negative result is the finding.** Infrastructure hunting yielded three FQDNs and no new IPs
   across a full day. The reason — scanner-invisible C2 on shared commodity hosting — is a
   substantive characterisation of the actor's tradecraft, and it is reported as such in
   [`../intelligence/assessment.md`](../intelligence/assessment.md).
