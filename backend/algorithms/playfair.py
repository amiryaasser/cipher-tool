def _clean(s):
    return "".join(c for c in s.upper() if c.isalpha() and c.isascii()).replace("J", "I")

def _square(key):
    key = _clean(key)
    if not key:
        raise ValueError("Playfair key must contain letters")
    seen = []
    for c in key + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if c not in seen:
            seen.append(c)
    return seen  # 25 letters, row-major

def _pairs(text):
    text, out, i = _clean(text), [], 0
    while i < len(text):
        a = text[i]
        b = text[i + 1] if i + 1 < len(text) else "X"
        if a == b:
            b = "X"; i += 1
        else:
            i += 2
        out.append((a, b))
    return out

def _process(pairs, sq, d):
    res = []
    for a, b in pairs:
        ra, ca = divmod(sq.index(a), 5)
        rb, cb = divmod(sq.index(b), 5)
        if ra == rb:
            ca, cb = (ca + d) % 5, (cb + d) % 5
        elif ca == cb:
            ra, rb = (ra + d) % 5, (rb + d) % 5
        else:
            ca, cb = cb, ca
        res.append(sq[ra * 5 + ca] + sq[rb * 5 + cb])
    return "".join(res)

def encrypt(text, key):
    if not _clean(text):
        raise ValueError("Text must contain letters")
    return _process(_pairs(text), _square(key), 1)

def decrypt(text, key):
    t = _clean(text)
    if not t or len(t) % 2:
        raise ValueError("Ciphertext must have an even number of letters")
    return _process([(t[i], t[i + 1]) for i in range(0, len(t), 2)], _square(key), -1)
