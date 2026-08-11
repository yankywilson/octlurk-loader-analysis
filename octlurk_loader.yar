/*
    OctLurk loader - static detection
    Author : Col. Wilson
    Date   : 2026-08-11
    Ref    : 9ea2f55c1c91d04820f5082cf113c73c6320b157baa98d69654117cfc8458296
    License: MIT

    Design note
    -----------
    Path fragments are deliberately NOT the primary anchor - the payload path
    changes between builds (this sample: bootcache.dat; a sibling reported by
    Kaspersky: Welcome01.wav). The durable anchors are the obfuscation STRUCTURE,
    the export pair, and the actor-chosen hash constants.

    djb2 + PEB walking is communal technique. It is used here only in
    combination, never alone.
*/

rule OctLurk_Loader
{
    meta:
        description = "OctLurk loader - export pair, fragment pool, ntdll hash constants"
        author      = "Col. Wilson"
        date        = "2026-08-11"
        reference   = "https://securelist.com/octlurk-silklurk-backdoors-central-asia/120840/"
        hash        = "9ea2f55c1c91d04820f5082cf113c73c6320b157baa98d69654117cfc8458296"
        confidence  = "high"

    strings:
        // --- exported function names (ordinals 1 and 2) ---
        $e1 = "Refresh" ascii fullword
        $e2 = "RegisterService" ascii fullword

        // --- build artefact: internal DLL name ---
        $dll = "a.dll" ascii fullword

        // --- .rdata fragment pool: 4-byte-aligned NUL-terminated chunks ---
        // "C:" "\Wi" "ndow"  - obfuscation structure, survives a path change
        $pool = { 43 3A 00 00 5C 57 69 00 6E 64 6F 77 00 00 00 00 }

        // --- decoy accumulator fragments: pure builder residue, no function ---
        $decoy = { 30 00 00 00 20 00 00 00 63 00 00 00 75 00 00 00
                   6C 00 00 00 72 00 00 00 35 00 00 00 6C 5F 65 00 }

        // --- djb2 constants (actor-chosen targets) ---
        $h_ntdll = { 41 81 F8 53 17 E6 70 }     // cmp r8d, 0x70E61753  -> ntdll.dll
        $h_alloc = { BA EC B8 83 F7 }           // mov edx, 0xF783B8EC  -> NtAllocateVirtualMemory
        $h_free  = { BA 09 C6 02 28 }           // mov edx, 0x2802C609  -> NtFreeVirtualMemory

        // --- djb2 kernel with uppercase folding ---
        $djb2 = { 6B ?? 21 }                    // imul r?d, r?d, 0x21

    condition:
        uint16(0) == 0x5A4D
        and filesize < 1MB
        and (
              ( all of ($e*) and $dll )
              or $pool
              or $decoy
              or ( 2 of ($h_*) )
              or ( $djb2 and 1 of ($h_*) )
        )
}

rule OctLurk_Loader_BuilderArtifacts
{
    /*
        Retrohunt rule. Targets artefacts produced by the BUILDER rather than
        this specific build - expected to survive a payload-path change and to
        surface sibling samples.
    */
    meta:
        description = "OctLurk builder artefacts - decoy pool and hash triple"
        author      = "Col. Wilson"
        date        = "2026-08-11"
        confidence  = "medium"
        note        = "designed for retrohunt; tolerate false negatives, not false positives"

    strings:
        $decoy   = { 30 00 00 00 20 00 00 00 63 00 00 00 75 00 00 00
                     6C 00 00 00 72 00 00 00 35 00 00 00 6C 5F 65 00 }
        $h_ntdll = { 41 81 F8 53 17 E6 70 }
        $h_alloc = { BA EC B8 83 F7 }
        $h_free  = { BA 09 C6 02 28 }

    condition:
        uint16(0) == 0x5A4D and ( $decoy or 2 of ($h_*) )
}

rule OctLurk_Payload_Container
{
    /*
        Candidate payload container (e.g. bootcache.dat).

        LOW confidence by design - a 256-byte random key prefix followed by
        XOR ciphertext has no reliable magic. This rule finds CANDIDATES for
        triage, not confirmed containers. Validate with tools/octlurk_unpack.py.

        Deliberately scoped to a directory-based Sigma/KQL pre-filter; running
        it filesystem-wide will produce noise.
    */
    meta:
        description = "Candidate OctLurk payload container - REQUIRES VALIDATION"
        author      = "Col. Wilson"
        date        = "2026-08-11"
        confidence  = "low"

    condition:
        filesize > 1000                 // loader guard: cmp eax, 0x3E8
        and filesize > 265              // loader guard: size >= N + 9
        and uint16(0) != 0x5A4D         // not a PE
        and uint32(0) != 0x464C457F     // not an ELF
        and uint16(0) != 0x8B1F         // not gzip
        and not (uint8(0) == 0x78 and (uint8(1) == 0x9C or uint8(1) == 0x01 or uint8(1) == 0xDA))
        and uint32(0) != 0x46464952     // not RIFF/WAV
}
