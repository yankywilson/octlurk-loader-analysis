# Attribution Assessment

**Judgement: the OctLurk loader is technically consistent with the cluster tracked as UAT-7290 /
CL-STA-0969, but the available evidence does not establish the link. Confidence: LOW to MODERATE.**

---

## What supports a link

**Infrastructure overlap.** `154.196.162.76` appears in the STS TrustFall infrastructure list
(14 Nov 2025) and is independently attributed by Kaspersky to LurkProxy as `dns.ssentialserv.xyz`
(30 Jul 2026). Two vendors, two families, one address. *(CORROBORATED.)*

**Vendor statement.** Kaspersky states three TrustFall C2 addresses were reused by OctLurk and
LurkProxy. Public data supports one. *(PUBLISHED, partially unreconciled.)*

**Community tagging.** VirusTotal comments on MystRodX samples carry `#uat-7290`. *(UNTRUSTED,
third-party.)*

**Cluster naming across vendors.** Cisco Talos tracks the SilentRaid/MystRodX operator as
**UAT-7290**; Unit 42 as **CL-STA-0969**; QiAnXin XLab reports the implant as **MystRodX**.

---

## What weakens it, and why the ceiling is low

### The tooling is communal

Every "sophisticated" technique in this loader is off-the-shelf:

| Technique | Also documented in |
|---|---|
| djb2 (seed 5381) API hashing | CastleLoader/CastleBot, Mustang Panda PlugX, public reflective-loader rewrites |
| PEB `InLoadOrderModuleList` walking | Textbook; MITRE lists scanning for seed 5381 as a generic T1027.007 detection |
| `NtAllocateVirtualMemory` over `VirtualAlloc` | CastleBot does this explicitly to avoid kernel32 hooks |
| Reflective PE loading | Derived from publicly available implementations since 2008 |

None of it is actor-specific. **Communal tooling caps attribution at LOW.**

The one genuinely distinctive element is a **defect**: the module-name hash reads bytes from a
UTF-16LE string with broken NUL handling, collapsing to `(first character, length)`. Correct
implementations do not do this. Mustang Panda's variant lowercases; this one uppercases. That is a
build fingerprint useful for **clustering samples** — not for attributing an operator.

### ORB infrastructure is shared by design

UAT-7290 is reported to construct operational relay boxes used by multiple China-nexus actors, with
noted overlaps against Stone Panda/APT10 and RedFoxtrot/Nomad Panda. **Shared C2 infrastructure
between two families is therefore expected even when the operators differ.** An overlap of one
address is weak in this context.

### Single-vendor dependency

Most OctLurk attribution rests on Kaspersky alone, and three of their IOC-level claims do not
reconcile against public data. **Single-vendor attribution caps at MODERATE.**

### The one national-CERT attribution is deliberately unstated

STS assigns the activity to **STA-2201** and **STA-2404**, describing the latter as formed from a
restructuring of "Capybarastan's" strategic support forces. Capybarastan is a fictional country used
as a placeholder throughout the deck.

The choice signals an attribution held but not publicly stated. **It is not evidence of a specific
country and must not be treated as such.**

---

## Cluster designations

| Vendor | Designation | Applied to |
|---|---|---|
| Kaspersky | *(unattributed)* — "one Chinese-speaking actor," medium confidence | OctLurk, SilkLurk, LurkProxy |
| Cisco Talos | **UAT-7290** | SilentRaid, ORB construction |
| Unit 42 | **CL-STA-0969** | Associated cluster |
| QiAnXin XLab | **MystRodX / ChronosRAT** | Linux implant |
| STS (Kazakhstan) | **STA-2201**, **STA-2404** | TrustFall infrastructure |

**No public source maps the STS designations to the Western ones.** Doing so rigorously would be
original contribution, and it is the most promising open thread from this work.

---

## Language for downstream use

> The OctLurk loader shares at least one C2 address with infrastructure independently attributed to
> the TrustFall/MystRodX operator, tracked by Cisco Talos as UAT-7290 and by Unit 42 as
> CL-STA-0969. Given that this operator is reported to build relay infrastructure used by multiple
> China-nexus actors, and that the loader's implementation techniques are communal rather than
> distinctive, **this assessment does not attribute OctLurk to UAT-7290**. The relationship is
> assessed as **possible** (LOW to MODERATE) and would require either a second independent
> infrastructure overlap or a non-communal code-level artefact to raise.
