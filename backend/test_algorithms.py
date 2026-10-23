import random
import string

import pytest
from fastapi.testclient import TestClient
from Crypto.Cipher import DES as RefDES
from Crypto.Util.Padding import pad

from main import app
from algorithms import ALGORITHMS, caesar, playfair, hill, des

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


# ---------- API ----------
@pytest.mark.parametrize("algo,text,key", [
    ("caesar", "Hello", "3"), ("playfair", "HELLO", "MONARCHY"),
    ("hill", "HELP", "3 3 2 5"), ("des", "Hello World", "12345678"),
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
