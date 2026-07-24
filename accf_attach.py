#!/usr/bin/env python3
"""
Animal Crossing: City Folk (RUU*) WiiConnect24 mail-attachment crypto.

Reverse engineered from the USA main.dol:
  0x800EA2C8  pack + encrypt
  0x800EA584  decrypt + verify
  0x80414948  NETAESCreateEx(ctx, key, keylen, iv)  -> AES-128-CBC
  0x80413D44  NETHMACInit(ctx, alg, key, keylen)    -> alg 0x80497130 = SHA-1

The sender's Wii Number comes from the WC24 mail envelope (w<16 digits>@wii.com),
not from the blob itself.

Blob layout (total = N + 0x14, N a multiple of 16):
  [0x00 .. N)        AES-128-CBC ciphertext
  [N   .. N+0x10)    IV (16 random bytes, in the clear)
  [N+0x10 .. N+0x14) R  (4 random bytes, in the clear)

  key = R || u64be(wii_number) || 71 71 71 71
  iv  = the 16 bytes at offset N

Plaintext:
  0x00   u64be   sender Wii Number
  0x08   char[8] "BU2mori\\0"
  0x10   u32     payload length
  0x14   u32     version (2)
  0x18   u16     (blob_count << 14) | offset_of_second_payload
  0x1A   u16     stationery / letter type
  0x1C   u32     padding
  0x20   payload[length]
  ...    zero padding
  N-0x18 u32     S, HMAC salt (4 random bytes)
  N-0x14 u8[20]  HMAC-SHA1 over plaintext[0 : N-0x18] with key
                 u64be(wii_number) || S || 45 30 39 CB FE 19 DA 72
"""
import hashlib
import hmac
import os
import struct
import sys

from Crypto.Cipher import AES  # pycryptodome

MAGIC = b"BU2mori\0"
HMAC_TAIL = bytes([0x45, 0x30, 0x39, 0xCB, 0xFE, 0x19, 0xDA, 0x72])
KEY_TAIL = b"\x71\x71\x71\x71"
HEADER_SIZE = 0x20
TRAILER_SIZE = 0x18


def _aes_key(r4: bytes, wii_number: int) -> bytes:
    return r4 + struct.pack(">Q", wii_number) + KEY_TAIL


def _hmac_key(salt: bytes, wii_number: int) -> bytes:
    return struct.pack(">Q", wii_number) + salt + HMAC_TAIL


def decrypt(blob: bytes, wii_number: int) -> dict:
    """Decrypt and verify an attachment. Raises ValueError on any mismatch."""
    n = len(blob) - 0x14
    if n <= 0 or n % 16:
        raise ValueError("bad blob length %d" % len(blob))

    iv = blob[n:n + 0x10]
    r4 = blob[n + 0x10:n + 0x14]
    pt = AES.new(_aes_key(r4, wii_number), AES.MODE_CBC, iv).decrypt(blob[:n])

    salt = pt[n - TRAILER_SIZE:n - 0x14]
    want = pt[n - 0x14:n]
    got = hmac.new(_hmac_key(salt, wii_number), pt[:n - TRAILER_SIZE],
                   hashlib.sha1).digest()
    if not hmac.compare_digest(got, want):
        raise ValueError("HMAC mismatch (wrong Wii Number, or corrupt blob)")

    hdr_num, magic, length, ver, packed, typ = struct.unpack(">Q8sIIHH", pt[:0x1C])
    if magic != MAGIC:
        raise ValueError("bad magic %r" % magic)
    if ver != 2:
        raise ValueError("unsupported version %d" % ver)
    if hdr_num != wii_number:
        raise ValueError("header Wii Number does not match the envelope")

    count, off2 = packed >> 14, packed & 0x3FFF
    data = pt[HEADER_SIZE:HEADER_SIZE + length]
    return {
        "wii_number": hdr_num,
        "version": ver,
        "type": typ,
        "count": count,
        "second_offset": off2,
        "data": data,
        "parts": [data[:off2], data[off2:]] if count > 1 else [data],
    }


def encrypt(payload: bytes, wii_number: int, typ: int, second_offset: int = 0,
            count: int = 1) -> bytes:
    """Build an attachment blob the game will accept."""
    n = (len(payload) + 0x47) & ~0xF
    pt = bytearray(n)
    struct.pack_into(">Q8sIIHH", pt, 0, wii_number, MAGIC, len(payload), 2,
                     (count << 14) | (second_offset & 0x3FFF), typ)
    pt[HEADER_SIZE:HEADER_SIZE + len(payload)] = payload

    salt = os.urandom(4)
    pt[n - TRAILER_SIZE:n - 0x14] = salt
    pt[n - 0x14:n] = hmac.new(_hmac_key(salt, wii_number),
                              bytes(pt[:n - TRAILER_SIZE]), hashlib.sha1).digest()

    iv, r4 = os.urandom(16), os.urandom(4)
    ct = AES.new(_aes_key(r4, wii_number), AES.MODE_CBC, iv).encrypt(bytes(pt))
    return ct + iv + r4


def main(argv):
    if len(argv) != 3:
        print("usage: accf_attach.py <attachment.bin> <sender_wii_number>",
              file=sys.stderr)
        return 2

    with open(argv[1], "rb") as f:
        blob = f.read()
    result = decrypt(blob, int(argv[2]))

    print("Wii Number : %016d" % result["wii_number"])
    print("version    : %d" % result["version"])
    print("type       : %d" % result["type"])
    print("blobs      : %d" % result["count"])
    if result["count"] > 1:
        print("2nd offset : 0x%X" % result["second_offset"])

    out = argv[1] + ".dec"
    with open(out, "wb") as f:
        f.write(result["data"])
    print("wrote %s (%d bytes)" % (out, len(result["data"])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
