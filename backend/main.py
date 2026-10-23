from pathlib import Path
import sys

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from algorithms import ALGORITHMS

app = FastAPI(title="Classical & DES Cipher API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

class Req(BaseModel):
    algorithm: str
    text: str
    key: str

def run(req, op):
    algo = ALGORITHMS.get(req.algorithm.lower())
    if not algo:
        raise HTTPException(400, f"Unknown algorithm. Choose from: {', '.join(ALGORITHMS)}")
    if not req.text.strip():
        raise HTTPException(400, "Text is empty")
    if not req.key.strip():
        raise HTTPException(400, "Key is empty")
    try:
        return {"result": getattr(algo, op)(req.text, req.key)}
    except (ValueError, TypeError) as e:
        raise HTTPException(400, str(e))

@app.post("/api/encrypt")
def encrypt(req: Req): return run(req, "encrypt")

@app.post("/api/decrypt")
def decrypt(req: Req): return run(req, "decrypt")

@app.get("/api/health")
def health(): return {"status": "ok"}

FRONT = Path(__file__).resolve().parent.parent / "frontend"
if FRONT.exists():
    app.mount("/", StaticFiles(directory=FRONT, html=True), name="frontend")
