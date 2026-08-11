# Indicators of Compromise

**Read [`RETRACTED.md`](RETRACTED.md) before actioning anything here.** Seven candidate indicators
were tested and discarded during this research; they are listed there so nobody re-derives them.

Confidence per [`../docs/methodology.md`](../docs/methodology.md).

---

## Host — file paths

| Indicator | Type | Confidence | Source |
|---|---|---|---|
| `C:\Windows\Tasks\bootcache.dat` | Payload container | **HIGH** | **NOVEL** — own RE, corroborated by 2 sandboxes |
| `C:\Windows\Media\Welcome01.wav` | Payload container, sibling build | MODERATE | Kaspersky |
| `C:\Windows\System32\oleasapi.dll` | Loader | MODERATE | Kaspersky |
| `C:\Windows\System32\msbasesysdc.dll` | Loader | MODERATE | Kaspersky |
| `C:\Windows\System32\Waavsstrace.dll` | Loader | MODERATE | Kaspersky |
| `C:\Windows\System32\msdctries.dll` | Loader | MODERATE | Kaspersky |
| `C:\Windows\System32\SystemSettings.Publishing.dll` | Loader | MODERATE | Kaspersky |
| `C:\ProgramData\intel\mscastrac.dll` | Loader (this sample) | **HIGH** | Kaspersky + own |

> **Hunt the directory, not the filename.** The container name changes per build.
> `C:\Windows\Tasks\*.dat` is the durable pattern.

---

## Host — hashes

| SHA256 | File | Note |
|---|---|---|
| `9ea2f55c1c91d04820f5082cf113c73c6320b157baa98d69654117cfc8458296` | `mscastrac.dll` | **analysed here** |

| MD5 | File |
|---|---|
| `7c2f64461bb519c6cbf1fc687675514c` | `mscastrac.dll` |
| `082d49ef9f14e6811d68c7e0e82e5069` | `oleasapi.dll` |
| `f4578e869a735cfad691f927bae3e638` | `msbasesysdc.dll` |
| `8269d6ba1b6842f9152c90cf7add9b93` | `vulkan-1.dll` (SilkLurk loader) |
| `a0cc7accc79abb0287aaba825d0351f0` | OctLurk backdoor (decrypted) |
| `ef59aad625eebda8650aec5820d6ce69` | `RasTls.dll` (PlugX loader) |

**None of the five sibling hashes were retrievable from public repositories** as of 2026-08-11. If
one surfaces in your estate, preserve it — it is a genuinely new artefact.

---

## Host — code fingerprints

| Type | Value |
|---|---|
| Imphash | `2e50ca2863ce772d6dd280ec10a96646` |
| Rich header hash | `69766dc7ce421f02e9d3c391ad4ea4fb` |
| SSDEEP | `3072:jRZjZErNWyWzX6fL0XBHig9AR0/izi7A3TjDhR27F2Ub/XoWchk:z9XBHid2/i3TjDz2C9k` |
| Internal DLL name | `a.dll` |
| Export pair | `Refresh` (ord 1) · `RegisterService` (ord 2) |
| PE TimeDateStamp | `0x653F505D` — **forged**; useful as a builder cluster key |
| djb2 constants | `0x70E61753` · `0xF783B8EC` · `0x2802C609` |

---

## Host — service names

`NgcCIntSvc` · `Cusrxsrv` · `specitsrc` · `cmtastsvc` · `PNRPHostSvc` · `vmictimerosync` ·
`vmicagent`

Several mimic legitimate Windows services. *(Source: Kaspersky.)*

---

## Network

> **The loader has no network code.** No `ws2_32`, `wininet`, `winhttp`, or `dnsapi`; no socket calls
> in 478 functions. Everything below belongs to the **backdoor** the loader injects.

### Domains — vendor-published

```
dns.multitoconference.com        tj.tajikistandip.com
fm01.clouddevicemetrics.com      confbase.mdpsupport.net
digital.leroymerling.com         api2.annoyingremote.com
about.blsouqs.com                ssl.blsouqs.com
dns.ssentialserv.xyz             tyhbgtyuj.gleeze.com
wedfcvbn.gleeze.com              rgnojb.casacam.net
ctyuhjerf.kozow.com              uyhvfredc.accesscam.org
gycudore.kozow.com
```

### Domains — NOVEL, not in vendor reporting

| FQDN | Resolved to | Window | Confidence |
|---|---|---|---|
| `nvwdvpzb.zone.id` | `45.32.152.50` | 2025-04-21 → 2025-06-19 | **MODERATE** |
| `vxbydp.zone.id` | `45.77.136.228` | 2025-04-21 → 2025-06-19 | **MODERATE** |
| `juywiqssk.2bd.net` | `95.179.141.26` | 2026-01-27 → **2026-08-11** | **MODERATE** |

The two `zone.id` names were provisioned **48 minutes apart on the same day**, each pointing at a
different published SilkLurk C2 — consistent with batch provisioning by one operator.

> **Do not blocklist `zone.id` or `2bd.net`.** Both are legitimate shared DDNS providers with many
> unrelated tenants. Only the specific labels above are actor-controlled.

### IP addresses

| IP | ASN / Org | Attribution | Confidence |
|---|---|---|---|
| `154.196.162.76` | AS17561 LARUS | LurkProxy C2; **also in STS TrustFall set** | **HIGH** |
| `95.179.210.138` | AS20473 Vultr | SilkLurk | MODERATE |
| `45.77.136.228` | AS20473 Vultr (NL) | SilkLurk — **live, ports 22/443** | MODERATE |
| `95.179.141.26` | AS20473 Vultr | SilkLurk — **live** | MODERATE |
| `45.32.152.50` | AS20473 Vultr (DE) | SilkLurk — **live, port 22** | MODERATE |
| `212.11.39.138` | AS984 Octopus Web | SilkLurk | MODERATE |
| `195.86.120.2` | AS984 Octopus Web | SilkLurk | MODERATE |
| `154.196.187.73` | AS17497 Liasail HK | SilkLurk — *see P-2* | **LOW** |
| `45.61.149.112` | AS14956 RouterHosting | SilkLurk | MODERATE |
| `64.7.198.130` | AS399629 BL Networks | PlugX | MODERATE |
| ~~`45.138.157.165`~~ | *(unannounced)* | **DO NOT BLOCK — shared hosting** | **EXCLUDED** |

### TrustFall / MystRodX — STS presentation, 14 Nov 2025

Related Linux implant infrastructure. Seven of these had not appeared in English-language reporting.

```
213.159.64.6      2.56.177.181      37.221.125.201    5.252.22.232
45.14.244.110     45.83.140.218     154.196.162.76    185.154.154.135
139.84.156.79   (distribution server, 2025-06-06)
```

Config filenames: `tcbipkrn.config`, `baeeajzb.config`. C2 URI: `/news/data_form.php`.

**Six of these are no longer announced in BGP** (`213.159.64.6`, `2.56.177.181`, `37.221.125.201`,
`5.252.22.232`, `45.14.244.110`, `45.83.140.218`) — the deck is nine months old. All 19 addresses
checked return **NOT OBSERVED** in GreyNoise.

---

## Notable non-indicators

| Value | Why it is here |
|---|---|
| `45.138.157.165` | Shared hosting — also served `feikuai.tv` / `feikuai.in` Mar 2025 → Jan 2026 |
| `blsougs.com` | **Does not exist.** Verisign returns `No match`. Transcription error for `blsouqs.com` |
| `assets.msn.com`, `23.195.81.72`, `23.195.81.107` | Sandbox background telemetry, not C2 |
| TCP port 64980 | Not a viable fingerprint — see [`RETRACTED.md`](RETRACTED.md) |

## Registration profile — `blsouqs.com`

| Field | Value |
|---|---|
| Registrar | Tucows |
| Nameservers | `1-you.njalla.no` · `2-can.njalla.in` · `3-get.njalla.fo` (**Njalla**) |
| Created | **2025-03-03** — four days before STS first investigated TrustFall |
| Registrant country | KN (St. Kitts & Nevis) |
| A record | **None ever observed** — exists to serve subdomains only |
| Certificates | None (CT Stream: 0) |
