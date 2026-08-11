# Detections

## What to deploy, in order

| Priority | Rule | Why |
|---|---|---|
| 1 | [`kql/hunting_queries.kql`](kql/hunting_queries.kql) **Q1/Q2** | Payload container access. Highest fidelity, near-zero volume. |
| 2 | [`sigma/octlurk_payload_container_access.yml`](sigma/) | Same logic, platform-neutral |
| 3 | [`yara/octlurk_loader.yar`](yara/octlurk_loader.yar) `OctLurk_Loader` | File scanning and retrohunt |
| 4 | [`sigma/octlurk_rwx_reflective_image.yml`](sigma/) | RWX region beginning with `MZ` |
| 5 | [`kql/hunting_queries.kql`](kql/hunting_queries.kql) **Q6** | Response validation — **read this before you stop a service** |

## Three things that will save you a bad call

**The loader has no network code.** No sockets in 478 functions. Any "contacted IP" in a sandbox
report for this sample is host background traffic. Network IOCs belong to the backdoor.

**`sc stop` does not stop it.** The service control interface is cosmetic — the SCM reports STOPPED
while the worker thread keeps running. Validate with Q6 and terminate the host process directly.

**Do not block `45.138.157.165`.** Published as an OctLurk C2, but it is shared hosting. Use
`dns.multitoconference.com` instead. See [`../iocs/IOCs.md`](../iocs/IOCs.md).

## Tuning notes

- **YARA path fragments are secondary.** The container filename changes per build. The durable
  anchors are the export pair, the fragment-pool structure, and the three djb2 constants.
- **`OctLurk_Payload_Container` is LOW confidence by design.** A 256-byte random key prefix has no
  magic bytes. Use it to shortlist candidates, then validate with
  [`../tools/octlurk_unpack.py`](../tools/octlurk_unpack.py).
- **`octlurk_volume_serial_keying.yml` is `level: low` deliberately.** Kernel32 image loads are
  everywhere. Use it only correlated with container access inside a short window.
- **RWX detection needs the MZ filter.** JIT engines allocate RWX legitimately; they do not place a
  PE header at the region base. This loader does.

## Testing

```bash
yara -r yara/octlurk_loader.yar /path/to/corpus/
```

Rules are written against the analysed sample. `OctLurk_Loader_BuilderArtifacts` is tuned for
retrohunt — it accepts false negatives to avoid false positives.
