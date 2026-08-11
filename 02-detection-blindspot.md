# Why Automated Analysis Misses This Loader

**Audience:** SOC analysts, detection engineers, anyone triaging on sandbox verdicts.

Kaspersky asserted that OctLurk's victim-specific encoding "makes reverse engineering and automated
detection considerably harder." They did not demonstrate it. This document does, across four
independent engines.

---

## The mechanism

The loader carries no payload. It reads one from `C:\Windows\Tasks\bootcache.dat` and decrypts it
with a key derived from the **C: volume serial number of the infected host**.

On any analysis machine:

1. `bootcache.dat` does not exist → `CreateFileA` fails → the loader returns
2. Even with the file present, the volume serial differs → decryption yields garbage
3. Nothing is written, injected, or transmitted

There is no evasion check, no sleep, no VM detection involved. The loader simply has nothing to do.

---

## Result 1 — Joe Sandbox

Analysis ID `1955397`, 6m 24s runtime.

| Field | Value |
|---|---|
| **Score** | **56 / 100** |
| Malware configuration | None extracted |
| Contacted domains / IPs | None |
| Dropped files | None |
| Signature categories | AV Detection 2, Compliance 1, System Summary 11 |

Every named signature is generic: multi-AV detection, suspended process creation, "may sleep
(evasive loops)," "program does not show much activity (idle)."

The API log captured the decisive event:

```
CreateFileA  C:\Windows\Tasks\bootcache.dat
             read attributes | synchronize | generic read
             → object name not found
```

**It also misdiagnosed the failure**, reporting *"Sample execution stops while process was sleeping
(likely an evasion)."* The loader was not evading. It called `CreateFileA`, got
`object name not found`, and returned.

That misdiagnosis propagates: VirusTotal's `long-sleeps` and `detect-debug-environment` behaviour
tags on this sample are the same artefact. **Discount both.**

---

## Result 2 — VirusTotal multi-sandbox

Four engines: C2AE, CAPA, CAPE, Zenbox.

| Field | Result |
|---|---|
| Detections | **NOT FOUND** |
| Sigma rules | **NOT FOUND** |
| IDS rules | **NOT FOUND** |
| Dropped files | **NOT FOUND** |
| MITRE signatures | 6 LOW, 10 INFO — nothing higher |

This run tried harder than Joe: the process tree shows `rundll32 ...,Refresh`,
`...,RegisterService`, **and** `...,#1`. It exercised the service export too.

Still nothing. **The failure is not a harness problem — it is structural.**

---

## Result 3 — what CAPA did get right

Static capability detection succeeded where dynamic analysis failed:

| Capability | What it corresponds to |
|---|---|
| "linked against ZLIB" | zlib 1.3.1, statically linked |
| "encode data using XOR" | double repeating-key XOR |
| "contain obfuscated stackstrings" | indexed byte-write string construction |
| "resolve function by parsing PE exports" | reflective import resolver |
| "enumerate PE sections" | reflective PE loader |
| "link function at runtime on Windows" | dynamic API resolution |
| "run as service" | `RegisterServiceCtrlHandlerW` |
| "hash data using djb2" | the ntdll resolver |

**Lesson for triage: static capability analysis beat four sandboxes on this sample.** When a
dynamic verdict comes back thin, run `capa` before dismissing.

---

## Three signatures to push back on

| Claim | Problem |
|---|---|
| MBC "Software Packing F0001" | Measured entropy: `.text` 6.015, `.rdata` 5.316. Not packed. Triggered by zlib's CRC32 and Huffman tables. |
| T1218 System Binary Proxy Execution | That is `rundll32` from the sandbox harness, not the malware. |
| "reference analysis tools strings" | 29 tool names searched, ASCII and UTF-16 — **zero hits**. Unverified. |

---

## Operational consequences

**1. A mid-band sandbox score is not a triage verdict.** 56/100 with no config and no C2 reads as
"probably not worth chasing." It is a China-nexus espionage loader.

**2. Detection must be static or behavioural on the host.** No detonation environment will produce
network IOCs for this family, because the loader has no network code at all and the backdoor never
decrypts.

**3. The "evasion" label is wrong and it matters.** An analyst who accepts it looks for anti-VM
tricks that do not exist, and misses the actual mechanism — an absent, host-keyed payload file.

**4. Hunt for the container, not the loader.** `C:\Windows\Tasks\bootcache.dat` is the reliable
artefact. See [`../detections/`](../detections/).

---

## Reproduce it

```
Sample : 9ea2f55c1c91d04820f5082cf113c73c6320b157baa98d69654117cfc8458296
Expect : no config, no C2, no drops, generic signatures only
Then   : capa <sample>   — compare what static capability detection surfaces
```
