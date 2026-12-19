"""Registry of all ciphers exposed by the API.

Every entry exposes encrypt(text, key) and decrypt(text, key) taking strings.
The Caesar module (written by teammates) requires an int key, so it is wrapped
with a small adapter instead of being modified.
"""
from types import SimpleNamespace

from . import caesar as _caesar
from . import playfair, hill, des, aes, rsa, sha256


def _int_key(key):
    try:
        return int(str(key).strip())
    except ValueError:
        raise ValueError("Caesar key must be a whole number, e.g. 3 or -3")


caesar = SimpleNamespace(
    encrypt=lambda text, key: _caesar.encrypt(text, _int_key(key)),
    decrypt=lambda text, key: _caesar.decrypt(text, _int_key(key)),
)

ALGORITHMS = {
    "caesar": caesar, "playfair": playfair, "hill": hill, "des": des,
    "aes": aes, "rsa": rsa, "sha256": sha256,
}
