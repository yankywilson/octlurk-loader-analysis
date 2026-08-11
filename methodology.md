# Methodology

## Estimative language — ICD 203

| Term | Probability | Used when |
|---|---|---|
| **HIGH** | 80–95% | Directly verified in the sample, or corroborated by two independent sources |
| **MODERATE** | 55–80% | Single credible source, or strong inference from verified facts |
| **LOW** | 20–55% | Plausible, limited evidence, or capped by a structural constraint |
| **EXCLUDED** | — | Tested and refuted; see [`../iocs/RETRACTED.md`](../iocs/RETRACTED.md) |

## Source tagging

| Tag | Meaning |
|---|---|
| **NOVEL** | Original to this research, not previously published |
| **CORROBORATED** | Independently confirmed by a second source |
| **PUBLISHED** | From vendor or government reporting |
| **UNTRUSTED** | Third-party user-submitted content, not verified |
| **EXCLUDED** | Tested and rejected |

## Standing rules

**Sample availability is a Phase-0 gate.** Analysis does not begin until a sample is in hand. Where
a component could not be obtained — the `bootcache.dat` container, the five sibling loaders — that
is stated rather than inferred around.

**Null results are findings.** The multi-sandbox detection failure and the empty infrastructure
hunt are reported as substantive results, not omissions.

**Vendor labels are claims, not inherited truth.** Family names, IOC attributions, and behavioural
tags from vendor reporting are treated as sourced assertions and tested where possible. Three
Kaspersky IOC-level items are recorded as unreconciled.

**Communal tooling caps attribution at LOW.** djb2 API hashing, PEB walking, and reflective PE
loading are widely documented across unrelated actors. They cluster samples; they do not attribute
operators.

**Single-vendor attribution caps at MODERATE.**

**Shared infrastructure is non-attributive by default.** Operational relay networks are shared
between actors by design.

**Base-rate testing before pivoting.** Any candidate fingerprint — cert, JARM, banner, port, hash —
is first measured for population size. Seven hypotheses failed this check.

**Passive collection only.** No connections to actor infrastructure. No submissions to public
sandboxes or scanners as part of this research.

## Environment

| Purpose | Tool |
|---|---|
| Disassembly and decompilation | Ghidra 11.x |
| PE triage | Detect It Easy 3.10, `pefile`, `capstone` |
| Isolated analysis | FLARE-VM, Windows 11, VirtualBox, host-only networking |
| Passive DNS | Validin, ViewDNS, Robtex, SecurityTrails |
| Scan data | FOFA, Netlas, Shodan, GreyNoise, Hurricane Electric |
| Sample repositories | MalShare, MalwareBazaar, VirusTotal |

## Reproducing this work

Every claim in [`../analysis/01-loader-teardown.md`](../analysis/01-loader-teardown.md) is stated
with a virtual address against image base `0x180000000` and is checkable from the sample. Where a
claim could not be verified, the blocker is named in place.
