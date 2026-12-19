import sys
from pathlib import Path

# Make "algorithms" importable no matter where the app is started from
# (uvicorn inside backend/, or Vercel loading backend/main.py from the repo root).
sys.path.insert(0, str(Path(__file__).resolve().parent))

from typing import Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from algorithms import ALGORITHMS, rsa

app = FastAPI(title="Classical & DES Cipher API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

class Req(BaseModel):
    algorithm: str
    text: str
    key: str = ""

def run(req, op):
    algo = ALGORITHMS.get(req.algorithm.lower())
    if not algo:
        raise HTTPException(400, f"Unknown algorithm. Choose from: {', '.join(ALGORITHMS)}")
    if not req.text.strip():
        raise HTTPException(400, "Text is empty")
    if not getattr(algo, "NO_KEY", False) and not req.key.strip():
        raise HTTPException(400, "Key is empty")
    try:
        return {"result": getattr(algo, op)(req.text, req.key)}
    except (ValueError, TypeError) as e:
        raise HTTPException(400, str(e))

@app.post("/api/encrypt")
def encrypt(req: Req): return run(req, "encrypt")

@app.post("/api/decrypt")
def decrypt(req: Req): return run(req, "decrypt")

@app.get("/api/rsa/keygen")
def rsa_keygen(p: Optional[int] = None, q: Optional[int] = None):
    """RSA keys from primes p and q. Without p and q, random primes are chosen."""
    try:
        if p is None and q is None:
            return rsa.random_keys()
        if p is None or q is None:
            raise ValueError("Send both p and q, or neither for random primes.")
        return rsa.keys_from_primes(p, q)
    except ValueError as e:
        raise HTTPException(400, str(e))

@app.get("/api/health")
def health(): return {"status": "ok"}

FRONT = Path(__file__).resolve().parent.parent / "frontend"
if FRONT.exists():
    app.mount("/", StaticFiles(directory=FRONT, html=True), name="frontend")