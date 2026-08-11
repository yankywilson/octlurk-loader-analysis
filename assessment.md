# Intelligence Assessment — OctLurk Loader

**Analyst:** Col. Wilson · **Date:** 11 August 2026 · **Collection:** passive OSINT only
**Estimative language:** ICD 203. See [`../docs/methodology.md`](../docs/methodology.md).

---

## Bottom line up front

A loader component of the OctLurk campaign was reverse engineered from a publicly available sample.
Analysis produced **five findings absent from vendor reporting**, **one correction to the vendor's
description of execution flow**, and **three IOC-level discrepancies** in published indicator sets.

Infrastructure enrichment was attempted and largely failed. That failure is itself assessed as a
finding: the actor's C2 does not respond to unauthenticated probes, and the remainder of their
infrastructure sits on shared commodity services that generate false positives under pivoting.

---

## Key judgements

**KJ-1.** The loader retrieves and decrypts a payload container keyed to the victim host's C: volume
serial number. *(HIGH — verified in disassembly.)*

**KJ-2.** The PE compile timestamp is forged. The binary statically links zlib 1.3.1, released
January 2024, while its header claims October 2023. *(HIGH — the `/Brepro` alternative is excluded
by the absence of an `IMAGE_DEBUG_TYPE_REPRO` entry.)*

**KJ-3.** The service control interface is cosmetic. `sc stop` causes the SCM to report STOPPED while
the worker thread continues executing. *(HIGH — the state global has 21 references, none from the
worker.)*

**KJ-4.** Key 1 ships inside the payload container rather than the loader, reducing effective
cryptographic strength from a notional 2^32 to approximately 2^24 against a known-plaintext oracle.
*(HIGH — explicit pointer arithmetic in the decompiler.)*

**KJ-5.** C2 infrastructure is source-filtered or protocol-gated, returning zero application data to
unauthenticated connections. *(MODERATE — three independent observations: Shodan empty banner,
Netlas absence, and a packet capture in which a browser received no response across 22 flows.)*

**KJ-6.** The technical link between OctLurk and the cluster tracked as UAT-7290 / CL-STA-0969 is
supported but not established. *(LOW to MODERATE — see [`attribution.md`](attribution.md).)*

---

## What is new

| # | Finding | Source | Confidence |
|---|---|---|---|
| 1 | Container path `C:\Windows\Tasks\bootcache.dat` | Own RE, corroborated by 2 sandboxes | **HIGH** |
| 2 | Forged compile timestamp | Own RE | **HIGH** |
| 3 | `RegisterService` to `CreateThread(0x180007160)`, not `Refresh` | Own RE | **HIGH** |
| 4 | Service state is cosmetic; `sc stop` ineffective | Own RE | **HIGH** |
| 5 | K1 carried in the container | Own RE | **HIGH** |
| 6 | Decoy string accumulator (`"0  l54327"`) | Own RE | **HIGH** |
| 7 | Multi-sandbox detection failure, four engines | Own testing | **HIGH** |
| 8 | Three new actor FQDNs | Passive DNS | **MODERATE** |
| 9 | `45.138.157.165` is shared hosting, not dedicated C2 | Passive DNS | **MODERATE** |
| 10 | `blsougs.com` (published in a VT collection) does not exist | Registry + passive DNS | **HIGH** |

---

## Vendor parity — three unreconciled items

Presented as gaps, not errors. Each states what would close it.

### P-1 · Overlap count

Kaspersky states that **three** TrustFall C2 addresses were also used by OctLurk and LurkProxy.
Intersecting Kaspersky's 11 published addresses with the 9 in the STS presentation yields **one**:
`154.196.162.76`.

*Closes if:* the remaining two appear in STS slide imagery not covered by text extraction, or in
non-public material available to Kaspersky.

### P-2 · `154.196.187.73`

Attributed to `uyhvfredc.accesscam.org`. Passive DNS shows only 2020-2021 resolutions to unrelated
Chinese domains — no campaign-era history.

*Closes if:* a passive DNS provider with better coverage of that range shows the resolution.

### P-3 · `45.138.157.165` granularity

Published as an OctLurk C2. This address concurrently hosted `feikuai.tv` and `feikuai.in` from
March 2025 to January 2026 — long-running commercial Chinese domains with NetEase 163 SPF records
and a Google Search Console verification TXT.

**Operational consequence: do not block this IP.** Only `dns.multitoconference.com` is safe to
action. IP-level blocking would affect unrelated traffic.

*Closes if:* the operator confirms dedicated tenancy, or the domains prove actor-controlled.

---

## Infrastructure — assessed characteristics

*(MODERATE, multi-source)*

| Characteristic | Evidence |
|---|---|
| Commodity VPS | Vultr AS20473 across NL and DE; also DigitalOcean, ColoCrossing, LARUS, Liasail |
| **At least six** free DDNS providers | `gleeze.com`, `kozow.com`, `casacam.net`, `accesscam.org`, `zone.id`, `2bd.net` — the last two are new |
| Two naming disciplines | Keyboard-mash labels on DDNS (`tyhbgtyuj`, `ctyuhjerf`); themed apexes on registered domains (`tajikistandip`, `blsouqs`) |
| Privacy registration | `blsouqs.com`: Tucows, **Njalla** nameservers, St. Kitts registrant, created **2025-03-03**, and **no A record ever observed** |
| Scanner-invisible C2 | Zero application data returned to unauthenticated probes |

The `blsouqs.com` creation date falls **four days before** STS first investigated TrustFall
(2025-03-07). A domain that exists only to serve subdomains, behind privacy DNS, registered at the
campaign's opening — assessed as prepositioned lure infrastructure. *(MODERATE.)*

`blsouqs` plausibly evokes **BLS International**, a visa-outsourcing contractor operating consular
services across Central Asia and the Middle East, against a victim set heavy on ministries of
foreign affairs. *(LOW — thematic inference only, no technical corroboration.)*

---

## Intelligence gaps

| Gap | Impact |
|---|---|
| No `bootcache.dat` sample exists publicly | Backdoor behaviour entirely unknown |
| Five sibling loader hashes published, **none retrievable** | No cross-variant diffing |
| STS slide imagery not machine-readable | Two of three claimed overlaps unresolved |
| Kaspersky's non-public telemetry | P-1 through P-3 cannot be closed from open sources |

---

## Confidence discipline applied

- Single-vendor attribution capped at **MODERATE**
- Communal tooling (djb2 + PEB walking, reflective loading) capped at **LOW** for attribution
- Shared ORB infrastructure treated as non-attributive by design
- Null results recorded as findings, not omissions
- Seven hypotheses retracted after base-rate testing — [`../iocs/RETRACTED.md`](../iocs/RETRACTED.md)
