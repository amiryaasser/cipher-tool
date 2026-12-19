import random
import string

import pytest
from fastapi.testclient import TestClient
from Crypto.Cipher import DES as RefDES
from Crypto.Util.Padding import pad

from main import app
import hashlib
from Crypto.Cipher import AES as RefAES
from algorithms import ALGORITHMS, caesar, playfair, hill, des, aes, rsa, sha256

client = TestClient(app)


# ---------- Caesar ----------
def test_caesar_known():
    assert caesar.encrypt("Hello, World!", "3") == "Khoor, Zruog!"
    assert caesar.decrypt("Khoor, Zruog!", "3") == "Hello, World!"

@pytest.mark.parametrize("k", ["-30", "-1", "0", "26", "100"])
def test_caesar_roundtrip(k):
    assert caesar.decrypt(caesar.encrypt("AbZ xyz!", k), k) == "AbZ xyz!"

def test_caesar_bad_key():
    with pytest.raises(ValueError):
        caesar.encrypt("abc", "x")


# ---------- Playfair ----------
def test_playfair_known():
    assert playfair.encrypt("INSTRUMENTS", "MONARCHY") == "GATLMZCLRQXA"
    assert playfair.decrypt("GATLMZCLRQXA", "MONARCHY") == "INSTRUMENTSX"

def test_playfair_double_letters():
    c = playfair.encrypt("BALLOON", "KEYWORD")
    assert playfair.decrypt(c, "KEYWORD") == "BALXLOON"

def test_playfair_errors():
    with pytest.raises(ValueError): playfair.encrypt("HELLO", "123")
    with pytest.raises(ValueError): playfair.decrypt("ABC", "KEY")


# ---------- Hill ----------
def test_hill_known():
    assert hill.encrypt("ACT", "GYBNQKURP") == "POH"
    assert hill.decrypt("POH", "GYBNQKURP") == "ACT"

def test_hill_2x2_roundtrip():
    assert hill.decrypt(hill.encrypt("HELP", "3 3 2 5"), "3 3 2 5") == "HELP"

def test_hill_non_invertible():
    with pytest.raises(ValueError): hill.encrypt("HELP", "2 4 6 8")

def test_hill_bad_key_size():
    with pytest.raises(ValueError): hill.encrypt("HELP", "1 2 3")


# ---------- DES (compared with pycryptodome) ----------
def test_des_matches_reference():
    rnd = random.Random(7)
    for _ in range(50):
        key = "".join(rnd.choices(string.ascii_letters + string.digits, k=8))
        txt = "".join(rnd.choices(string.ascii_letters + " ", k=rnd.randint(1, 40)))
        ref = RefDES.new(key.encode(), RefDES.MODE_ECB).encrypt(pad(txt.encode(), 8)).hex().upper()
        assert des.encrypt(txt, key) == ref
        assert des.decrypt(ref, key) == txt

def test_des_unicode_roundtrip():
    assert des.decrypt(des.encrypt("مرحبا", "12345678"), "12345678") == "مرحبا"

def test_des_errors():
    with pytest.raises(ValueError): des.encrypt("hi", "short")
    with pytest.raises(ValueError): des.decrypt("zz", "12345678")
    with pytest.raises(ValueError): des.decrypt("00" * 8, "12345678")


# ---------- AES ----------
@pytest.mark.parametrize("key,ct", [
    ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
    ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
])
def test_aes_fips197_vectors(key, ct):
    rk, nr = aes.expand_key(bytes.fromhex(key))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes.encrypt_block(pt, rk, nr).hex() == ct
    assert aes.decrypt_block(bytes.fromhex(ct), rk, nr) == pt

def test_aes_matches_reference_cbc():
    rnd = random.Random(11)
    for klen in (16, 24, 32):
        key = "".join(rnd.choices(string.ascii_letters + string.digits, k=klen))
        txt = "".join(rnd.choices(string.ascii_letters + " ", k=rnd.randint(1, 60)))
        iv = bytes(rnd.getrandbits(8) for _ in range(16))
        ref = (iv + RefAES.new(key.encode(), RefAES.MODE_CBC, iv).encrypt(pad(txt.encode(), 16))).hex().upper()
        assert aes.encrypt(txt, key, iv=iv) == ref
        assert aes.decrypt(ref, key) == txt

def test_aes_unicode_roundtrip_and_random_iv():
    k = "0123456789abcdef"
    c1, c2 = aes.encrypt("مرحبا", k), aes.encrypt("مرحبا", k)
    assert c1 != c2 and aes.decrypt(c1, k) == aes.decrypt(c2, k) == "مرحبا"

def test_aes_errors():
    with pytest.raises(ValueError): aes.encrypt("hi", "short")
    with pytest.raises(ValueError): aes.decrypt("zz", "0123456789abcdef")
    with pytest.raises(ValueError): aes.decrypt("00" * 31, "0123456789abcdef")
    with pytest.raises(ValueError): aes.decrypt(aes.encrypt("hello", "0123456789abcdef"), "fedcba9876543210")


# ---------- SHA-256 ----------
def test_sha256_known():
    assert sha256.hash_text("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert sha256.hash_text("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

def test_sha256_matches_hashlib():
    rnd = random.Random(3)
    for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000):
        s = "".join(rnd.choices(string.printable, k=n))
        assert sha256.hash_text(s) == hashlib.sha256(s.encode()).hexdigest()
    assert sha256.hash_text("مرحبا") == hashlib.sha256("مرحبا".encode()).hexdigest()

def test_sha256_decrypt_not_allowed():
    with pytest.raises(ValueError): sha256.decrypt("abc", "")


# ---------- RSA (educational) ----------
def test_rsa_keys_known():
    k = rsa.keys_from_primes(61, 53)
    assert (k["n"], k["phi"], k["e"], k["d"]) == (3233, 3120, 7, 1783)
    assert k["public"] == "7,3233" and k["private"] == "1783,3233"

def test_rsa_is_prime():
    assert [x for x in range(20) if rsa.is_prime(x)] == [2, 3, 5, 7, 11, 13, 17, 19]
    assert rsa.is_prime(999983) and not rsa.is_prime(999981)

def test_rsa_text_roundtrip():
    k = rsa.keys_from_primes(61, 53)
    for m in ("Hi", "Hello RSA " * 20, "مرحبا بالعالم"):
        c = rsa.encrypt(m, k["public"])
        assert rsa.decrypt(c, k["private"]) == m

def test_rsa_number_mode():
    k = rsa.keys_from_primes(61, 53)
    c = rsa.encrypt("65", k["public"])
    assert c == str(pow(65, 7, 3233)) and rsa.decrypt(c, k["private"]) == "65"

def test_rsa_small_n_roundtrip():
    k = rsa.keys_from_primes(2, 5)                 # n = 10 -> 3-bit blocks
    assert rsa.decrypt(rsa.encrypt("abc", k["public"]), k["private"]) == "abc"

def test_rsa_random_keys():
    for _ in range(5):
        k = rsa.random_keys()
        assert rsa.decrypt(rsa.encrypt("random keys", k["public"]), k["private"]) == "random keys"

def test_rsa_errors():
    with pytest.raises(ValueError): rsa.keys_from_primes(4, 7)       # 4 not prime
    with pytest.raises(ValueError): rsa.keys_from_primes(7, 7)       # equal
    with pytest.raises(ValueError): rsa.keys_from_primes(2, 3)       # no valid e
    with pytest.raises(ValueError): rsa.encrypt("hi", "notakey")
    with pytest.raises(ValueError): rsa.encrypt("", "7,3233")
    with pytest.raises(ValueError): rsa.decrypt("abc", "1783,3233")
    with pytest.raises(ValueError): rsa.decrypt("99999 1", "1783,3233")


# ---------- API ----------
@pytest.mark.parametrize("algo,text,key", [
    ("caesar", "Hello", "3"), ("playfair", "HELLO", "MONARCHY"),
    ("hill", "HELP", "3 3 2 5"), ("des", "Hello World", "12345678"),
    ("aes", "Hello World", "0123456789abcdef"),
])
def test_api_roundtrip(algo, text, key):
    enc = client.post("/api/encrypt", json={"algorithm": algo, "text": text, "key": key})
    assert enc.status_code == 200
    dec = client.post("/api/decrypt", json={"algorithm": algo, "text": enc.json()["result"], "key": key})
    assert dec.status_code == 200
    assert dec.json()["result"].upper().replace("X", "") == text.upper().replace("X", "").replace(" ", "") or dec.json()["result"] == text

@pytest.mark.parametrize("body", [
    {"algorithm": "rot13", "text": "a", "key": "1"},
    {"algorithm": "caesar", "text": "", "key": "1"},
    {"algorithm": "caesar", "text": "a", "key": ""},
    {"algorithm": "caesar", "text": "a", "key": "abc"},
    {"algorithm": "des", "text": "a", "key": "1"},
    {"algorithm": "hill", "text": "a", "key": "2 4 6 8"},
])
def test_api_errors(body):
    r = client.post("/api/encrypt", json=body)
    assert r.status_code == 400 and r.json()["detail"]

def test_frontend_served():
    assert "Cipher Tool" in client.get("/").text


def test_api_rsa_flow():
    keys = client.get("/api/rsa/keygen?p=61&q=53").json()
    assert keys["n"] == 3233
    enc = client.post("/api/encrypt", json={"algorithm": "rsa", "text": "hello", "key": keys["public"]})
    assert enc.status_code == 200
    dec = client.post("/api/decrypt", json={"algorithm": "rsa", "text": enc.json()["result"], "key": keys["private"]})
    assert dec.json()["result"] == "hello"
    assert client.get("/api/rsa/keygen").status_code == 200            # random primes
    assert client.get("/api/rsa/keygen?p=4&q=7").status_code == 400
    assert client.get("/api/rsa/keygen?p=7").status_code == 400

def test_api_sha256_no_key_needed():
    r = client.post("/api/encrypt", json={"algorithm": "sha256", "text": "abc"})
    assert r.status_code == 200
    assert r.json()["result"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert client.post("/api/decrypt", json={"algorithm": "sha256", "text": "abc"}).status_code == 400
