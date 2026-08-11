# Source Assessment

Graded per [`../docs/methodology.md`](../docs/methodology.md). Tags: **NOVEL** (own analysis),
**CORROBORATED** (independently confirmed), **PUBLISHED** (vendor reporting), **EXCLUDED** (tested
and rejected).

---

## S-1 · Kaspersky GReAT — PUBLISHED

*OctLurk and SilkLurk backdoors in Central Asia*, 30 July 2026
`https://securelist.com/octlurk-silklurk-backdoors-central-asia/120840/`

Primary vendor report. Sole source for most C2 attribution, victim sectors, and the campaign name.
Single-vendor — **attribution capped at MODERATE**. Three IOC-level items do not reconcile against
public data; see [`assessment.md`](assessment.md).

---

## S-2 · JSC State Technical Service (Kazakhstan) — PUBLISHED, primary

**«Киберразведка: понять, чтобы нейтрализовать»** — *Cyber Intelligence: understand in order to
neutralise*

| Field | Value |
|---|---|
| Speaker | **Аскар Дюсекеев (Askar Dyusekeyev)**, Head, Malware Research Center |
| Organisation | АО «Государственная техническая служба» (JSC State Technical Service) |
| Venue | **Profit Security Day 2025**, InterContinental Almaty |
| Date | **14 November 2025** |
| Slides | `profitday.kz/pdf/security2025/15.pdf` (21.8 MB, 20 slides) |
| Recording | `youtu.be/8eueDGkMMlo?t=26395` |
| Contact | `virlab@cert.gov.kz` |

**Provenance correction.** Kaspersky cites this as "a public report by Kazakhstan's State Technical
Service (STS) company." It is a **conference presentation by a named analyst**, not a formal
advisory. First-hand national-CERT telemetry, but grade it accordingly.

### Contents

Timeline: TrustFall first investigated **2025-03-07**; distribution server `139.84.156.79` identified
2025-06-06; MystRodX first detected 2025-08-27; configs extracted and infrastructure enumerated
2025-10-07.

Eight TrustFall C2 addresses, of which **seven had not appeared in English-language reporting**.
Config filenames `tcbipkrn.config`, `baeeajzb.config`. C2 URI `/news/data_form.php`.

**Precedence:** STS was ~10 months ahead of Cisco Talos on UAT-7290 and ~16 months ahead of
Kaspersky. The deck records "НЕТ УПОМИНАНИЙ" / "НЕТ СОВПАДЕНИЙ" (no mentions / no matches) three
times each — documented null results from their March 2025 public-source searches, establishing
independent discovery.

### Two caveats

**Method.** STS enumerated infrastructure by **active client emulation and network probing**. Cite
the result; do not replicate the method under a passive-only standard.

**Attribution.** The deck attributes activity to clusters **STA-2201** and **STA-2404**, describing
STA-2404 as formed from a restructuring of "**Капибарстан**" (Capybarastan) strategic support
forces. Capybarastan is a fictional placeholder country used throughout. A national CERT inventing a
country name in a public deck indicates an attribution held but not publicly stated. **Treat the
country as unstated** — do not upgrade it by inference.

---

## S-3 · MalwareBazaar — CORROBORATED

Six MystRodX ELF samples, uploaded 2025-08-27 by `smica83`, origin HU. One
(`e053b559ebc2c132af42c6f16dde6afb7a411ac7f9f90b5c67bfbe015eca1e8f`, filename
`removestring_byxlab`) classified by Intezer as **ChronosRAT**.

Loader imphash `2e50ca2863ce772d6dd280ec10a96646` produced **zero results**. Tags `OctLurk`,
`SilkLurk`, `TrustFall`, `LurkProxy` produced **zero results**.

---

## S-4 · VirusTotal community comments — UNTRUSTED, third-party

Nine comments on the MystRodX samples reference a Nextron YARA rule
(`MAL_ELF_MystRodX_Backdoor_Aug25`), families `mystrodx` and **`rushdrop`**, and tag **`#uat-7290`**.

Independent community tagging of the MystRodX to UAT-7290 link. Comment content is user-submitted
and **was not independently verified**. `rushdrop` is a family name appearing nowhere else in this
investigation and remains unchased.

---

## S-5 · Own analysis — NOVEL

Static RE of `9ea2f55c…` in Ghidra, plus programmatic PE analysis. Every claim in
[`../analysis/01-loader-teardown.md`](../analysis/01-loader-teardown.md) is reproducible from the
sample. Unverified items are marked in place.

---

## S-6 · Passive DNS and scan data — CORROBORATED / EXCLUDED

Validin, ViewDNS, Robtex, Hurricane Electric, FOFA, Netlas, Shodan, GreyNoise, MalShare.

Produced three new FQDNs and the shared-hosting finding on `45.138.157.165`. Also produced **seven
hypotheses that failed base-rate testing** — [`../iocs/RETRACTED.md`](../iocs/RETRACTED.md).

Blocked during collection: crt.sh (502 throughout), Censys / SecurityTrails history / Silent Push /
Hunt.io (login), ZoomEye (network filter), Validin (quota).
