# OctLurk Loader — Complete Teardown

**Sample:** `mscastrac.dll`
**SHA256:** `9ea2f55c1c91d04820f5082cf113c73c6320b157baa98d69654117cfc8458296`
**MD5:** `7c2f64461bb519c6cbf1fc687675514c`
**Image base:** `0x180000000` — all addresses below are virtual

Every claim here was verified in Ghidra against the sample. Where something could not be verified,
it says so.

---

## 1. File profile

| Field | Value |
|---|---|
| Type | PE32+ DLL, x64, console subsystem |
| Size | 208,896 bytes |
| Sections | `.text` `.rdata` `.data` `.pdata` `.gfids` `.reloc` |
| Entry point | `0x180012620` (CRT stub) |
| Compiler | MSVC 19.00.24215 (VS2015 U3), LTCG |
| Linker | 14.00.24215 |
| **Internal DLL name** | **`a.dll`** |
| Imphash | `2e50ca2863ce772d6dd280ec10a96646` |
| Rich header hash | `69766dc7ce421f02e9d3c391ad4ea4fb` |
| PDB | Stripped — POGO/ILTCG debug entries only, no CodeView |
| TLS callbacks | None |
| Resources | None |
| Authenticode | Unsigned |
| Overlay | None |
| Section slack | 1,492 bytes, all zero |

**Not packed.** `.text` entropy 6.015, `.rdata` 5.316. Any tooling reporting "software packing" is
matching zlib's CRC32 and Huffman tables.

**Only 69 of 478 functions are reachable** from the malicious entry points. The remaining 409 are
statically-linked MSVC CRT and zlib. Actor-written code is roughly 15% of the binary.

### Exports

| Ordinal | Name | RVA |
|---|---|---|
| 1 | `Refresh` | `0x18000ae60` |
| 2 | `RegisterService` | `0x18000ea40` |

No forwarders.

---

## 2. Two execution paths — and a correction to vendor reporting

Kaspersky states that the service calls `RegisterService`, "which in turn invokes `Refresh`, the
method that contains the malicious code."

**The binary does not do this.** At `0x18000eb57`:

```asm
18000eb57  4c 8d 05 02 86 ff ff   LEA  R8, [FUN_180007160]
18000eb62  ff 15 10 55 01 00      CALL [KERNEL32.DLL::CreateThread]
```

`0xeb5e − 0x79FE = 0x7160`. In the x64 calling convention, `R8` is `lpStartAddress`.

**`RegisterService` spawns a thread at `0x180007160` — an unexported internal function.** The
`Refresh` export is a separate, parallel implementation reached only by direct invocation.

| Path | Entry | Reached via |
|---|---|---|
| Service | `FUN_180007160` | SCM → `RegisterService` → `CreateThread` |
| Direct | `Refresh` (ordinal 1) | Exported, callable directly |

The two are functionally equivalent. Evidence: every string fragment in the `.rdata` pool carries
exactly **5 cross-references from each function**, and both produce byte-identical append sequences
(24 real, 9 decoy, same order).

---

## 3. String obfuscation

Two mechanisms, both defeating `strings` and FLOSS.

### 3.1 Fragment pool

A table of 4-byte-aligned NUL-terminated chunks at `.rdata:0x18002e090`–`0x18002e114` (34 cells),
concatenated at runtime.

```
0x18002e0e0  43 3A 00 00   "C:"
0x18002e0e4  5C 57 69 00   "\Wi"
0x18002e0e8  6E 64 6F 77   "ndow"
0x18002e0f0  73 5C 54 61   "s\Ta"
0x18002e0f8  73 6B 73 5C 62 "sks\b"
0x18002e100  6F 6F 74 00   "oot"
0x18002e104  63 61 00 00   "ca"
0x18002e108  63 68 65 2E 64 "che.d"
0x18002e110  61 74 00 00   "at"
```

→ **`C:\Windows\Tasks\bootcache.dat`**

The pool is shared with the reflective import resolver at `0x1800068b0`, which draws the `\`
separator from `0x18002e094`. It is a build-wide scheme, not a one-off.

### 3.2 Decoy accumulator

Two append functions write to two different `std::string` objects:

| Function | Target | Fate |
|---|---|---|
| `FUN_18000f930` | real accumulators | used |
| `FUN_18000f3d0` | decoy accumulator | **destroyed unread** |

Sorting the 33 appends by target:

```
REAL  (24) : C: \Wi ndow s\Ta sks\b oot ca che.d at
             c u r l_e as y _es cap e            → "curl_easy_escape"
DECOY  (9) : 0 ␣ ␣ l 5 4 3 2 7                   → "0  l54327"
```

The decoy string is initialised by `FUN_18000efc0`, fed every junk fragment, and freed by
`FUN_18000f110` without ever being read. An analyst who follows append call sites in address order
reconstructs `0 culr5l_e4as3y_es2cap7e` — the wrong answer. The `l` at `0x18002e0a8` is decoy-only.

### 3.3 Indexed stack strings

API names are written byte-by-byte at computed indices with `dec al`/`inc al` noise between writes:

```asm
C6 44 24 20 73      mov byte [rsp+0x20], 0x73    ; 's'
0F B6 44 24 20      movzx eax, byte [rsp+0x20]
FE C8 / FE C0       dec al / inc al               ; net zero
48 6B C0 09         imul rax, rax, 9              ; index
88 8C 04 B8 02 00 00  mov [rsp+rax+0x2B8], cl
```

Recovered: `GetProcessHeap`, `HeapAlloc`, `HeapFree`, `GetVolumeInformationW`, `%08X`,
`kernel32.dll` (wide).

Also built this way, with decoys: a wide buffer where index 2 is `'C'`, 3 is `':'`, 4 is `'\'`, and
`'A'`, `'B'`, `'D'` are junk. `lea rax, [rsp+0x1284]` takes the pointer at index 2 — yielding
**`"C:\"`**, the argument to `GetVolumeInformationW`.

---

## 4. Execution chain

```
1.  Build path from fragment pool                → C:\Windows\Tasks\bootcache.dat
2.  CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
3.  GetFileSize   → guard: size > 1000  (cmp eax, 0x3E8)
4.  ReadFile      → guard: size >= N + 9
5.  Resolve GetProcessHeap + HeapAlloc via PEB walk    → staging buffer
6.  Resolve GetVolumeInformationW via LoadLibraryW + GetProcAddress
7.  wsprintfA(buf, "%08X", volumeSerial)               → 8 ASCII hex chars
8.  Append that string 11× (for i=0; i<0xB; i++)       → 88-byte K2
9.  XOR pass 1: repeating key, K1 = container[0..255]
10. XOR pass 2: repeating key, K2
11. zlib uncompress()
12. NtAllocateVirtualMemory via djb2 hash              → RWX image buffer
13. Copy headers + sections, patch ImageBase
14. Apply relocations (FUN_180006760)
15. Resolve imports (FUN_1800068b0)
16. Call DllMain(base, DLL_PROCESS_ATTACH, NULL)
17. Resolve and call export "curl_easy_escape"(0)
```

### Key function map

| RVA | Role |
|---|---|
| `0x18000ae60` | `Refresh` — direct path |
| `0x180007160` | service worker — twin |
| `0x18000ea40` | `RegisterService` |
| `0x18000eb90` | service control handler |
| `0x180006290` | reflective PE loader |
| `0x1800068b0` | reflective import resolver |
| `0x180006760` | relocation processor |
| `0x1800117c0` | djb2 module resolver (PEB walk) |
| `0x180011877` | djb2 export-name hasher |
| `0x180011ae0` | `NtAllocateVirtualMemory` wrapper |
| `0x180011c10` | `NtFreeVirtualMemory` wrapper |
| `0x180012fe0` | zlib `uncompress` |
| `0x180013000` | zlib `uncompress2` |
| `0x18000f930` / `0x18000f3d0` | real / decoy string append |

---

## 5. Cryptography

### Container layout

```
bootcache.dat
  [0x000 .. 0x0FF]   Key 1 — 256 raw bytes, carried INSIDE the file
  [0x100 .. EOF   ]  ciphertext

  after XOR ×2:
    +0x000  DWORD  blob_length
    +0x004  blob[blob_length]
              +0x000  DWORD  uncompressed_size
              +0x004  zlib deflate stream
```

### N = 256, derived

```asm
0x18000c2cd  lea rax,[rsp+0xdb0] ; rep stosb 0x40C   ; zero a 1036-byte config struct
0x18000c31e  mov dword [rsp+0x11b0], 0x100           ; 0xdb0+0x400 = struct+0x400
0x18000c39f  lea rax,[rsp+0x9a0] ; rep movsb 0x40C   ; copy struct
             ∴ [rsp+0x9a0+0x400] = [rsp+0xda0] = 0x100
```

Struct layout: `{ char buf[1024]; DWORD keylen; DWORD; DWORD; }` = `0x40C`.

### Key split

At `0x18000c489` the decompiler shows the pointer arithmetic directly:

```c
local_f90 = local_10c0;          // key  = container base + 0
local_f98 = local_10c0 + 0x100;  // data = container base + 256
for (i = 0; i < datalen; i++) {
    *local_f98 ^= *local_f90;
    local_f98++; local_f90++;
    if (keylen <= ki) { ki = 0; local_f90 = local_10c0; }
}
```

**Key 1 is a 256-byte prefix of the container.** Kaspersky describes it as hardcoded in the loader;
in this build it is not.

### Key 2

`"%08X"` of the C: volume serial, appended 11 times → 88 bytes. Mathematically identical to the
8-byte key repeating, but the disassembly reads 88 and this is why.

### Design weakness

Both passes are repeating-key XOR, and **XOR is commutative**. Shipping K1 alongside the ciphertext
means the only real secret is K2 — eight characters from `[0-9A-F]`. The zlib header supplies known
plaintext:

```
K2[0] = cipher[0] ^ K1[0] ^ 0x78
```

Effective strength drops from a notional 2³² to roughly **2²⁴ with a known-plaintext oracle**. Any
recovered container is decryptable without access to the victim host. See
[`../tools/octlurk_unpack.py`](../tools/octlurk_unpack.py).

---

## 6. API resolution — two independent mechanisms

**Mechanism A — inlined case-insensitive compare.** Walks `PEB->Ldr`, lowercases each
`BaseDllName` character, compares to a stack-built wide `kernel32.dll`. Used for `GetProcessHeap`,
`HeapAlloc`, `HeapFree`.

**Mechanism B — djb2 hashing.** Walks `PEB->Ldr`, uppercase-folds, computes djb2 (init 5381, ×33).

```
gs:[0x30] → TEB → +0x60 → PEB → +0x18 → PEB_LDR_DATA → +0x10 → InLoadOrderModuleList
LDR_DATA_TABLE_ENTRY: +0x58 BaseDllName.Length · +0x60 .Buffer · +0x30 DllBase
```

| Constant | Resolves to |
|---|---|
| `0x70E61753` | `ntdll.dll` |
| `0xF783B8EC` | `NtAllocateVirtualMemory` |
| `0x2802C609` | `NtFreeVirtualMemory` |

Exactly three constants. A full sweep of `.text` for random-looking 32-bit immediates found no
others — the remainder are CRT (CPUID vendor strings, `STATUS_STACK_BUFFER_OVERRUN`).

> **The export hashes were cracked against a dictionary, not a live `ntdll.dll` export table.**
> Verify with [`../tools/verify_hashes.py`](../tools/verify_hashes.py) before relying on them.

### The module hash is broken

The loop reads **bytes** from a UTF-16LE `UNICODE_STRING`, and its NUL handling advances the pointer
twice:

```
i=0 : 'n'  → hash 'N', i=1
i=1 : 0x00 → i=2, hash 0, i=3      ← 't' at i=2 is skipped
i=3 : 0x00 → i=4, hash 0, i=5      ← 'd' skipped
```

Only the first character reaches the hash. The result collapses to a function of
`(first letter, character count)`. Independently confirmed by brute force: `first='N',
zero_rounds=9`.

Any 9-character module name beginning with `n`/`N` collides. This is an implementation defect, and
it is more distinctive than the algorithm — **djb2 + PEB walking is communal technique**, documented
across CastleLoader, Mustang Panda PlugX, and public reflective-loader rewrites. It carries no
attribution weight. See [`../intelligence/attribution.md`](../intelligence/attribution.md).

---

## 7. Reflective PE loader — `0x180006290`

```c
bVar1 = FUN_1800064b0(param_1);                        // already-loaded guard
uVar3 = FUN_180006bd0(param_1, buf, size);             // validate PE headers
iVar2 = FUN_180006ce0(param_1);                        // SizeOfImage
puVar4 = FUN_1800115f0(0, iVar2, 0x3000, 0x40);        // ← RWX allocation
FUN_180006e10(param_1, puVar4, param_2);               // map headers + sections
if (*(int *)(param_1[4] + 0xb0) != 0)                  // DataDirectory[5] BASERELOC
    FUN_180006760(param_1, puVar4);                    // relocations
uVar5 = FUN_1800068b0(param_1, puVar4);                // imports
*(void **)(param_1[4] + 0x30) = puVar4;                // patch ImageBase
*param_1 = puVar4 + *(uint *)(param_1[4] + 0x28);      // + AddressOfEntryPoint
iVar2 = (*(code *)*param_1)(puVar4, 1, 0);             // DllMain(base, ATTACH, NULL)
```

`0x3000` = `MEM_COMMIT|MEM_RESERVE`, **`0x40` = `PAGE_EXECUTE_READWRITE`**.

Struct offsets confirm `param_1[4]` is `IMAGE_NT_HEADERS64*`: `+0xb0`/`+0xb4` = `DataDirectory[5]`,
`+0x30` = `OptionalHeader.ImageBase`, `+0x28` = `AddressOfEntryPoint`.

**The payload is a DLL.** Called with `DLL_PROCESS_ATTACH`; on FALSE return the loader calls
`DLL_PROCESS_DETACH`, wipes, and frees.

### Anti-forensics

Both failure paths zero the entire image before freeing:

```c
for (lVar6 = image_size; lVar6 != 0; lVar6--) { *puVar7 = 0; puVar7++; }
FUN_180011650(puVar4, 0);
```

A responder who catches a failed load recovers nothing from that region.

### Detection consequence

Headers are **copied**, and `ImageBase` is patched in place — so the RWX region **begins with an
intact `MZ`/`PE`**. Many reflective loaders erase the header to defeat exactly this. This one does
not. See [`../detections/`](../detections/).

---

## 8. Service subsystem

`RegisterService` registers a control handler and reports RUNNING before spawning the worker:

| Field | Value |
|---|---|
| `dwServiceType` | `0x10` — `SERVICE_WIN32_OWN_PROCESS` |
| `dwControlsAccepted` | **7** — STOP \| PAUSE_CONTINUE \| SHUTDOWN |
| `dwWaitHint` | 10000 ms |
| Handle global | `DAT_180032bb8` |
| State global | `DAT_180032bc0` |

The handler at `0x18000eb90` implements **all five control codes** with correct pending→final
transitions and checkpoints:

| Code | Control | States written |
|---|---|---|
| 1 | STOP | 3 (STOP_PENDING) → 1 (STOPPED) |
| 2 | PAUSE | 6 → 7 |
| 3 | CONTINUE | 5 → 4 |
| 4 | INTERROGATE | read → echo |
| 5 | SHUTDOWN | 1 |

### The state is cosmetic

`DAT_180032bc0` has **21 cross-references — every one inside `RegisterService` or the handler.**
Neither `Refresh` nor `FUN_180007160` reads it. No `LEA` on the address either, so no pointer
aliasing.

The STOP branch sets the global, calls `SetServiceStatus` twice, and returns. **No `ExitProcess`, no
thread termination, no event signal.**

```
sc stop <service>   → SCM reports STOPPED
sc query <service>  → STATE : 1  STOPPED
```

…while the worker keeps running in the host process. **A responder who stops the service and moves
on has accomplished nothing.**

`DAT_180032bc0` sits at RVA `0x32bc0`, past `.data`'s raw size — it is BSS, zero at load. Its value
in a memory dump reflects only what the SCM was last told.

The effort spent implementing a spec-correct state machine was spent entirely on **blending**.

---

## 9. Forged compile timestamp

| Artifact | Value |
|---|---|
| PE `TimeDateStamp` | `0x653F505D` = **2023-10-30 06:42:37 UTC** |
| `.rdata:0x180024408` | `1.3.1` |
| `.rdata:0x180024ed0` | `" deflate 1.3.1 Copyright 1995-`**`2024`**` Jean-loup Gailly and Mark Adler "` |
| `.rdata:0x180026520` | `" inflate 1.3.1 Copyright 1995-`**`2024`**` Mark Adler "` |

zlib 1.3.1 was released in **January 2024**. The binary contains a human-readable "2024" copyright
string while its header claims October 2023.

The version string is not inert — `uncompress2` passes it to `inflateInit_(strm, "1.3.1", 0x58)`
at runtime, where `0x58` = `sizeof(z_stream)` on x64.

**The `/Brepro` counter-argument is ruled out.** MSVC's reproducible-build flag replaces
`TimeDateStamp` with a content hash, but also emits an `IMAGE_DEBUG_TYPE_REPRO` (type 16) debug
entry. This binary carries only type 13 (POGO) and type 14 (ILTCG). No REPRO record — the field is a
genuine timestamp, and it disagrees with the payload.

---

## 10. Network behaviour

**None.**

Imports are KERNEL32 (76, predominantly CRT), USER32 (1 — `wsprintfA`), ADVAPI32 (2 —
`RegisterServiceCtrlHandlerW`, `SetServiceStatus`). There is no `ws2_32`, `wininet`, `winhttp`, or
`dnsapi`. No socket calls anywhere in 478 functions.

Sandbox reports showing "contacted IPs" or "contacted domains" for this sample are recording host
background traffic. Treat any such entry as noise.

---

## 11. What could not be verified

| Item | Blocker |
|---|---|
| Container layout against a real `bootcache.dat` | No sample published |
| `NtAllocateVirtualMemory` / `NtFreeVirtualMemory` hashes | Cracked by dictionary; needs a live `ntdll.dll` |
| OctLurk backdoor behaviour | Entirely out of scope — gated behind the container |

Kaspersky lists five sibling loader hashes (`oleasapi.dll`, `msbasesysdc.dll`, and others). **None
were retrievable from public repositories.** Cross-variant diffing was not possible. That IOC-to-
sample availability gap is itself worth noting.

---

*Tooling: Ghidra 11.x · Detect It Easy 3.10 · pefile · capstone · FLARE-VM (Windows 11, host-only).*
