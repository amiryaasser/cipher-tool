"""AES (128 / 192 / 256-bit keys) implemented from scratch (FIPS 197).

Mode: CBC with PKCS#7 padding and a random 16-byte IV.
encrypt() returns HEX of  IV + ciphertext;  decrypt() expects that same hex.
Key: exactly 16, 24 or 32 characters (UTF-8 bytes) -> AES-128 / 192 / 256.
"""
import os


def _build_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)      # p *= 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09                                              # q /= 3
        x = q
        for n in range(1, 5):
            x ^= ((q << n) | (q >> (8 - n))) & 0xFF
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _mul(a, b):
    """Multiply in GF(2^8) with the AES polynomial."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
        b >>= 1
    return r


def expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i: 4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    # one 16-byte round key per round
    return [sum(w[4 * r: 4 * r + 4], []) for r in range(nr + 1)], nr


def _add_round_key(s, rk):
    return [a ^ b for a, b in zip(s, rk)]


def _shift_rows(s):
    return [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]


def _inv_shift_rows(s):
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[r + 4 * ((c + r) % 4)] = s[r + 4 * c]
    return out


def _mix(s, m):
    out = []
    for c in range(4):
        col = s[4 * c: 4 * c + 4]
        for r in range(4):
            out.append(_mul(col[0], m[r][0]) ^ _mul(col[1], m[r][1]) ^
                       _mul(col[2], m[r][2]) ^ _mul(col[3], m[r][3]))
    return out


MIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
INV_MIX = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]


def encrypt_block(block, round_keys, nr):
    s = _add_round_key(list(block), round_keys[0])
    for r in range(1, nr):
        s = [SBOX[b] for b in s]
        s = _shift_rows(s)
        s = _mix(s, MIX)
        s = _add_round_key(s, round_keys[r])
    s = [SBOX[b] for b in s]
    s = _shift_rows(s)
    return bytes(_add_round_key(s, round_keys[nr]))


def decrypt_block(block, round_keys, nr):
    s = _add_round_key(list(block), round_keys[nr])
    for r in range(nr - 1, 0, -1):
        s = _inv_shift_rows(s)
        s = [INV_SBOX[b] for b in s]
        s = _add_round_key(s, round_keys[r])
        s = _mix(s, INV_MIX)
    s = _inv_shift_rows(s)
    s = [INV_SBOX[b] for b in s]
    return bytes(_add_round_key(s, round_keys[0]))


def _key_bytes(key):
    kb = key.encode("utf-8")
    if len(kb) not in (16, 24, 32):
        raise ValueError("AES key must be exactly 16, 24 or 32 characters "
                         "(AES-128 / 192 / 256).")
    return kb


def encrypt(plaintext, key, iv=None):
    rk, nr = expand_key(_key_bytes(key))
    iv = iv if iv is not None else os.urandom(16)
    data = plaintext.encode("utf-8")
    pad = 16 - len(data) % 16
    data += bytes([pad]) * pad
    out, prev = bytearray(iv), iv
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = encrypt_block(block, rk, nr)
        out += prev
    return bytes(out).hex().upper()


def decrypt(ciphertext_hex, key):
    rk, nr = expand_key(_key_bytes(key))
    try:
        raw = bytes.fromhex(ciphertext_hex.strip())
    except ValueError:
        raise ValueError("Ciphertext must be hex characters only (0-9, A-F).")
    if len(raw) < 32 or len(raw) % 16 != 0:
        raise ValueError("Invalid ciphertext length (expected IV + whole 16-byte blocks).")
    prev, out = raw[:16], bytearray()
    for i in range(16, len(raw), 16):
        block = raw[i:i + 16]
        out += bytes(a ^ b for a, b in zip(decrypt_block(block, rk, nr), prev))
        prev = block
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("Invalid padding: wrong key or corrupted ciphertext.")
    try:
        return bytes(out[:-pad]).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Invalid padding: wrong key or corrupted ciphertext.")
