# OctLurk Loader — Static Analysis and Detection Engineering

Independent reverse engineering of the **OctLurk** loader (`mscastrac.dll`), a component of a
China-nexus espionage campaign against government organisations in Central Asia.

**Sample:** `9ea2f55c1c91d04820f5082cf113c73c6320b157baa98d69654117cfc8458296`
**Analyst:** Col. Wilson · **Published:** August 2026 · **Sourcing:** passive OSINT only

---

## Why this exists

Kaspersky GReAT [published on OctLurk/SilkLurk](https://securelist.com/octlurk-silklurk-backdoors-central-asia/120840/)
on 30 July 2026 with IOCs but no detection content and no loader teardown. This repository fills
that gap: a complete static analysis of the loader, working detections, a payload decryptor, and a
sourced intelligence assessment.

It contains **five findings not present in vendor reporting**, one **correction to the vendor's
execution-flow description**, and a documented set of **retracted hypotheses** — see
[`iocs/RETRACTED.md`](iocs/RETRACTED.md).

---

## Start here

| You are a… | Go to |
|---|---|
| **SOC defender** | [`detections/`](detections/) — YARA, Sigma, KQL. Then [`iocs/IOCs.md`](iocs/IOCs.md) |
| **Security analyst** | [`analysis/02-detection-blindspot.md`](analysis/02-detection-blindspot.md) — why sandboxes miss this |
| **Intelligence analyst** | [`intelligence/assessment.md`](intelligence/assessment.md) — ICD-203 graded assessment |
| **Reverse engineer** | [`analysis/01-loader-teardown.md`](analysis/01-loader-teardown.md) — full subsystem map |

---

## Key findings

| # | Finding | Confidence |
|---|---|---|
| 1 | Payload container path `C:\Windows\Tasks\bootcache.dat` — not in vendor reporting | **HIGH** |
| 2 | PE compile timestamp is **forged** — binary links zlib 1.3.1 (2024) but claims Oct 2023 | **HIGH** |
| 3 | `RegisterService` spawns an unexported worker thread, **not** the `Refresh` export as reported | **HIGH** |
| 4 | Service control state is **cosmetic** — `sc stop` reports STOPPED while the loader keeps running | **HIGH** |
| 5 | Encryption key 1 ships **inside the payload container**, collapsing the two-key scheme | **HIGH** |
| 6 | C2 infrastructure is source-filtered — returns zero bytes to unauthenticated probes | **MODERATE** |

Full reasoning and evidence in [`analysis/`](analysis/). Confidence definitions in
[`docs/methodology.md`](docs/methodology.md).

---

## Quick start

**Hunt for it (Microsoft Defender XDR):**

```kql
DeviceFileEvents
| where FolderPath has @"C:\Windows\Tasks\" and FileName endswith ".dat"
| where InitiatingProcessFileName in~ ("svchost.exe", "services.exe")
```

**Scan for the loader:**

```bash
yara detections/yara/octlurk_loader.yar /path/to/samples/
```

**Recover a payload container:**

```bash
python3 tools/octlurk_unpack.py bootcache.dat            # brute-force the volume serial
python3 tools/octlurk_unpack.py bootcache.dat 1A2B3C4D   # known serial
```

---

## Repository layout

```
analysis/       Reverse engineering write-ups
intelligence/   CTI assessment, source grading, attribution
detections/     YARA · Sigma · KQL
tools/          Payload container decryptor
iocs/           Indicators, and the retraction log
docs/           Methodology and confidence language
```

---

## Scope and honesty notes

**What this covers:** the loader only. The OctLurk backdoor itself is gated behind a payload
container (`bootcache.dat`) that has never been published. No sample of it exists publicly, so the
backdoor's behaviour is out of scope. This is stated plainly rather than inferred around.

**What was retracted:** seven hypotheses were tested and discarded during this work, including a
port-based C2 cluster and an apparent infrastructure rotation pattern. Both failed base-rate checks.
They are documented in [`iocs/RETRACTED.md`](iocs/RETRACTED.md) so nobody repeats them.

**Sourcing:** all collection was passive. No connections were made to actor infrastructure, and no
samples were submitted to public sandboxes as part of this research.

---

## Credit

Prior reporting this work builds on:

- Kaspersky GReAT — *OctLurk and SilkLurk backdoors in Central Asia*, 30 July 2026
- JSC State Technical Service (Kazakhstan) — A. Dyusekeyev, *Киберразведка: понять, чтобы нейтрализовать*, Profit Security Day 2025, 14 November 2025
- Cisco Talos — UAT-7290
- QiAnXin XLab — MystRodX

## License

MIT — see [`LICENSE`](LICENSE).
