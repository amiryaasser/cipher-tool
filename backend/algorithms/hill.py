from math import gcd, isqrt

def _parse_key(key):
    key = str(key).strip()
    if any(ch.isdigit() for ch in key):
        try:
            nums = [int(x) for x in key.replace(",", " ").split()]
        except ValueError:
            raise ValueError("Hill key numbers must be integers, e.g. '3 3 2 5'")
    else:
        nums = [ord(c) - 65 for c in key.upper() if c.isalpha()]
    n = isqrt(len(nums))
    if n < 2 or n * n != len(nums):
        raise ValueError("Hill key must have 4 or 9 values (2x2 or 3x3), or a 4/9-letter word")
    return [[nums[i * n + j] % 26 for j in range(n)] for i in range(n)]

def _det(m):
    if len(m) == 1: return m[0][0]
    return sum((-1) ** j * m[0][j] * _det([r[:j] + r[j + 1:] for r in m[1:]]) for j in range(len(m)))

def _inverse(m):
    n, d = len(m), _det(m) % 26
    if gcd(d, 26) != 1:
        raise ValueError(f"Key matrix is not invertible mod 26 (det={d})")
    dinv = pow(d, -1, 26)
    if n == 1: return [[dinv]]
    inv = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = [r[:j] + r[j + 1:] for k, r in enumerate(m) if k != i]
            inv[j][i] = ((-1) ** (i + j) * _det(minor) * dinv) % 26
    return inv

def _apply(text, m):
    n = len(m)
    nums = [ord(c) - 65 for c in text.upper() if c.isalpha() and c.isascii()]
    if not nums:
        raise ValueError("Text must contain letters")
    while len(nums) % n: nums.append(23)  # pad with X
    out = []
    for i in range(0, len(nums), n):
        blk = nums[i:i + n]
        out += [sum(m[r][c] * blk[c] for c in range(n)) % 26 for r in range(n)]
    return "".join(chr(x + 65) for x in out)

def encrypt(text, key):
    m = _parse_key(key); _inverse(m)
    return _apply(text, m)

def decrypt(text, key):
    return _apply(text, _inverse(_parse_key(key)))
