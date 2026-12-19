# Cipher Tool

A small full-stack web app that encrypts and decrypts text with six ciphers and a hash:
**Caesar**, **Playfair**, **Hill**, **DES**, **AES**, **RSA**, plus **SHA-256** hashing.

- **Backend:** Python + FastAPI (REST API, input validation, Swagger docs)
- **Frontend:** one static page (HTML / CSS / vanilla JS) served by the backend
- **Ciphers:** implemented from scratch in plain Python (no crypto library at runtime)
- **Deployment:** Render (free tier)

## Team

| # | Name |
|---|------|
| 1 | Romany Fahmy (روماني فهمي) |
| 2 | Mariam Atef (مريم عاطف) |
| 3 | Maria Soliman (ماريا سليمان) |
| 4 | Amir Rushdy (امير رشدي) |

---

## Table of contents

1. [Project structure](#1-project-structure)
2. [Quick start](#2-quick-start)
3. [How it works](#3-how-it-works)
4. [API reference](#4-api-reference)
5. [Algorithms and key formats](#5-algorithms-and-key-formats)
6. [Testing](#6-testing)
7. [Known limitations](#7-known-limitations)
8. [Deployment](#8-deployment)

---

## 1. Project structure

```
crypto-web/
├── backend/
│   ├── main.py                 # FastAPI app: endpoints, validation, serves the frontend
│   ├── requirements.txt        # dependencies (runtime + tests)
│   ├── test_algorithms.py      # unit tests + API tests
│   └── algorithms/
│       ├── __init__.py         # ALGORITHMS registry (+ Caesar key adapter)
│       ├── caesar.py
│       ├── playfair.py
│       ├── hill.py
│       ├── des.py
│       ├── aes.py
│       ├── rsa.py
│       └── sha256.py
├── frontend/
│   └── index.html              # user interface
├── render.yaml                 # Render deployment config
├── .gitignore
└── README.md
```

## 2. Quick start

Requirements: **Python 3.9+**.

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
```

Then open:

| URL | Description |
|---|---|
| http://localhost:8000 | the web app |
| http://localhost:8000/docs | interactive API docs (Swagger) |

## 3. How it works

```
Browser (index.html) --POST /api/encrypt | /api/decrypt--> main.py
      --> ALGORITHMS[name].encrypt / decrypt(text, key) --> {"result": "..."}
```

Every cipher module exposes `encrypt(text, key)` and `decrypt(text, key)` and
reports bad input with `ValueError`. The API turns that into an HTTP 400 with a
readable message, which the UI shows in red.

`caesar.py` requires an integer key while the API sends every key as a string, so a
small adapter in `algorithms/__init__.py` converts it (and rejects non-numbers)
without modifying the original file.

## 4. API reference

### `POST /api/encrypt` and `POST /api/decrypt`

Request body (JSON, all fields are strings):

```json
{ "algorithm": "hill", "text": "HELP", "key": "3 3 2 5" }
```

| Field | Values |
|---|---|
| `algorithm` | `caesar`, `playfair`, `hill`, `des`, `aes`, `rsa`, `sha256` |
| `text` | plain text (encrypt) or cipher text (decrypt). For DES / AES decrypt it is **hex**; for RSA it is numbers separated by spaces. |
| `key` | see section 5 |

- Success `200`: `{ "result": "..." }`
- Error `400`: `{ "detail": "human-readable message" }`

### `GET /api/rsa/keygen?p=61&q=53`

Builds RSA keys from two different primes (smaller than 10^12). Returns
`p, q, n, phi, e, d` and the strings `public` (`e,n`) and `private` (`d,n`).
Without `p` and `q` it picks two random primes.

### SHA-256

`POST /api/encrypt` with `{"algorithm": "sha256", "text": "abc"}` returns the hash.
No key is needed, and `/api/decrypt` returns 400 (one-way function).

### `GET /api/health`

Returns `{ "status": "ok" }`.

## 5. Algorithms and key formats

| Algorithm | Key | Notes |
|---|---|---|
| **Caesar** | integer, e.g. `3` or `-3` | Shifts letters, keeps case, leaves non-letters unchanged. |
| **Playfair** | a word, e.g. `MONARCHY` | 5x5 square, J merged into I. A repeated letter inside a pair gets an `X` between them; an odd last letter gets a trailing `X`. Only letters are processed. |
| **Hill** | 4 numbers (2x2) or 9 numbers (3x3), e.g. `3 3 2 5`; or a 4/9-letter word, e.g. `GYBNQKURP` | Matrix must be invertible mod 26 (gcd(det, 26) = 1). Text is padded with `X`. Output is upper-case letters only. |
| **DES** | exactly 8 characters (8 UTF-8 bytes) | ECB mode with PKCS#7 padding. Encrypt returns **hex**; decrypt expects hex. Supports Unicode text. |
| **AES** | exactly 16 / 24 / 32 characters (AES-128 / 192 / 256) | CBC mode, PKCS#7 padding, random 16-byte IV. Encrypt returns **hex** of `IV + ciphertext`; decrypt expects the same hex. |
| **RSA** | public key `e,n` to encrypt, private key `d,n` to decrypt (decimal; the UI builds them from two primes `p` and `q`) | Educational RSA: `e` = smallest number coprime with phi, text is turned into bits plus an end marker and encrypted in blocks of at most 8 bits. Output is numbers separated by spaces. A single number smaller than `n` is encrypted directly. |
| **SHA-256** | no key | One-way hash, 64 hex characters. No decrypt. |

Test vectors:

| Cipher | Input | Key | Output |
|---|---|---|---|
| Caesar | `Hello, World!` | `3` | `Khoor, Zruog!` |
| Playfair | `INSTRUMENTS` | `MONARCHY` | `GATLMZCLRQXA` |
| Hill | `ACT` | `GYBNQKURP` | `POH` |
| DES | `Hello World` | `12345678` | identical to `pycryptodome` output |
| AES | `00112233445566778899aabbccddeeff` (one block) | `000102…0f` | `69c4e0d86a7b0430d8cdb78070b4c55a` (FIPS-197) |
| SHA-256 | `abc` | – | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |

## 6. Testing

```bash
cd backend
pip install -r requirements.txt
pytest
```

The suite (47 tests) covers:

- known test vectors and round-trips for Caesar, Playfair and Hill
- DES compared against `pycryptodome` on 50 random keys/texts, plus Unicode, bad hex and bad padding
- AES against FIPS-197 vectors and `pycryptodome` (CBC, 128/192/256), SHA-256 against `hashlib`,
  RSA key generation (p=61, q=53 → n=3233, e=7, d=1783) and round-trips
- API round-trips, error responses (HTTP 400) and frontend serving

## 7. Known limitations

This is an educational project.

1. **Playfair and Hill do not restore the original text exactly.** Decryption returns
   the normalised text (upper-case, J→I, inserted `X`). Example: `HELLO` decrypts to `HELXLO`.
2. **RSA is a teaching implementation**: small primes and 8-bit blocks, so identical bytes always give identical blocks (like a substitution cipher). No OAEP or padding. Use a library for real systems.
3. **DES uses ECB mode**, so identical plaintext blocks give identical cipher blocks.
   DES itself is obsolete (56-bit key). Do not use it for real secrets.
4. **Keys travel in plain JSON.** Use HTTPS when deployed and never enter real secrets.
5. **CORS is open (`*`)** to simplify development.

## 8. Deployment

The backend also serves the frontend, so one service is enough.

**Render (free tier), using `render.yaml`:**

1. Push the project to GitHub (`backend/`, `frontend/`, `render.yaml` at the repo root).
2. Render → **New +** → **Blueprint** → select the repository.
3. Wait for the build, then open the generated `https://….onrender.com` URL.

**Without Blueprint (Web Service):**

- Build command: `pip install -r backend/requirements.txt`
- Start command: `cd backend && uvicorn main:app --host 0.0.0.0 --port $PORT`

The free tier sleeps after inactivity; the first request may take about 30 seconds.
