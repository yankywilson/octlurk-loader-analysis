#!/usr/bin/env python3
"""
verify_hashes.py - confirm the OctLurk djb2 export-hash constants against a
real ntdll.dll export table.

The constants below were cracked against a dictionary of common ntdll exports,
NOT against a live export table. This script closes that gap. Run it on a
Windows host (or point it at any extracted ntdll.dll).

    python3 verify_hashes.py C:\\Windows\\System32\\ntdll.dll

Expected:
    0x70e61753 -> ntdll.dll                 (module name hash - see note)
    0xf783b8ec -> NtAllocateVirtualMemory
    0x2802c609 -> NtFreeVirtualMemory

Also reports COLLISIONS. The loader's module-name hash is degenerate (it
collapses to first-character + length because of broken NUL handling on a
UTF-16LE string), so collisions there are expected and are themselves a finding.
"""
import sys

MASK = 0xFFFFFFFF
TARGETS = {
    0xF783B8EC: "expected: NtAllocateVirtualMemory",
    0x2802C609: "expected: NtFreeVirtualMemory",
}


def djb2_export(name: bytes) -> int:
    """djb2 over an ASCII export name, uppercase-folded.

    Matches the loop at RVA 0x180011877:
        cmp al, 0x61 ; jb skip ; add al, 0xE0   (i.e. -0x20)
        imul r8d, r8d, 0x21                     (x33)
        add  r8d, ecx
    """
    h = 5381
    for c in name:
        if c >= 0x61:
            c = (c + 0xE0) & 0xFF
        h = ((h * 33) + c) & MASK
    return h


def main(path: str) -> int:
    try:
        import pefile
    except ImportError:
        print("need pefile:  pip install pefile")
        return 2

    pe = pefile.PE(path)
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        print("no export directory in", path)
        return 2

    found = {t: [] for t in TARGETS}
    total = 0
    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if not sym.name:
            continue
        total += 1
        h = djb2_export(sym.name)
        if h in found:
            found[h].append(sym.name.decode())

    print(f"{path}\n{total} named exports hashed\n")
    rc = 0
    for target, note in TARGETS.items():
        names = found[target]
        if not names:
            print(f"  {target:#010x}  NO MATCH        <-- {note}")
            print("     -> the fold model is wrong; re-derive from 0x180011877")
            rc = 1
        elif len(names) == 1:
            print(f"  {target:#010x}  {names[0]}")
        else:
            print(f"  {target:#010x}  {len(names)} COLLISIONS: {names}")
            print("     -> hash is weaker than assumed; note in the write-up")
            rc = 1
    return rc


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    sys.exit(main(sys.argv[1]))
