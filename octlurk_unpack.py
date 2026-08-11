#!/usr/bin/env python3
"""
octlurk_unpack.py - recover the OctLurk loader payload from its container file.

Algorithm derived by static analysis of mscastrac.dll
(MD5 7c2f64461bb519c6cbf1fc687675514c), export Refresh @ RVA 0xae60.

Container layout (e.g. C:\\Windows\\Tasks\\bootcache.dat):
    [0x000 .. 0x0FF]   Key 1  - 256 raw bytes, carried INSIDE the file
    [0x100 .. EOF   ]  ciphertext

Decrypt:  plain = cipher ^ K1(period 256) ^ K2(period 8), then zlib.decompress
          K2 = ("%08X" % volume_serial_of_C).encode()   -> 8 ASCII hex chars

Loader guards:  filesize > 1000  AND  filesize >= 256 + 9
"""
import sys, zlib, time

KEYLEN, MIN_SIZE, SLACK = 0x100, 1000, 9
HEX = b"0123456789ABCDEF"
ZHDRS = ((0x78, 0x01), (0x78, 0x5E), (0x78, 0x9C), (0x78, 0xDA))


def xor_rep(buf, key):
    kl = len(key)
    return bytes(b ^ key[i % kl] for i, b in enumerate(buf))


def split(blob):
    if len(blob) <= MIN_SIZE or len(blob) < KEYLEN + SLACK:
        raise ValueError("fails loader size guards (>1000 and >=265 bytes)")
    return blob[:KEYLEN], blob[KEYLEN:]


def unpack(blob, serial):
    k1, cipher = split(blob)
    k2 = ("%08X" % (serial & 0xFFFFFFFF)).encode()
    return zlib.decompress(xor_rep(xor_rep(cipher, k1), k2))


def recover(blob, budget=None, progress=False):
    """Serial unknown. Solve K2[0..1] from the zlib header, brute the rest."""
    k1, cipher = split(blob)
    s1 = xor_rep(cipher, k1)          # K1 removed; XOR commutes so order is free
    probe, tried, t0 = s1[:512], 0, time.time()
    for cmf, flg in ZHDRS:
        c0, c1 = s1[0] ^ cmf, s1[1] ^ flg
        if c0 not in HEX or c1 not in HEX:
            continue
        for n in range(16 ** 6):
            k2 = bytes((c0, c1,
                        HEX[n & 0xF], HEX[(n >> 4) & 0xF], HEX[(n >> 8) & 0xF],
                        HEX[(n >> 12) & 0xF], HEX[(n >> 16) & 0xF], HEX[(n >> 20) & 0xF]))
            tried += 1
            # cheap reject: deflate block header bits in byte 2
            if (probe[2] ^ k2[2]) & 0x06 not in (0x00, 0x04, 0x02, 0x06):
                continue
            try:
                zlib.decompressobj().decompress(xor_rep(probe, k2))
            except zlib.error:
                continue
            try:
                return zlib.decompress(xor_rep(s1, k2)), k2, tried, time.time() - t0
            except zlib.error:
                continue
            finally:
                pass
            if budget and tried >= budget:
                return None, None, tried, time.time() - t0
    return None, None, tried, time.time() - t0


if __name__ == "__main__":
    data = open(sys.argv[1], "rb").read()
    if len(sys.argv) > 2:
        out = unpack(data, int(sys.argv[2], 16))
    else:
        out, k2, n, el = recover(data)
        print(f"recovered K2={k2.decode()} after {n} candidates in {el:.1f}s")
    open(sys.argv[1] + ".decrypted", "wb").write(out)
    print(f"wrote {len(out)} bytes  magic={out[:2]!r}")
