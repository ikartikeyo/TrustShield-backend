from dotenv import load_dotenv
load_dotenv()

import os
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from advanced_address_summary import build_advanced_summary

print("ETHERSCAN LOADED =", os.getenv("ETHERSCAN_API_KEY"))

app = FastAPI(title="TrustShield Backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "https://trust-shield-backend-2.onrender.com"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    input: str
    chain: str = "ethereum"

@app.get("/")
def root():
    return {
        "status": "ok",
        "service": "TrustShield Backend",
        "message": "API is running"
    }

@app.post("/api/scan")
async def scan(req: ScanRequest):
    try:
        return await build_advanced_summary(req.input, req.chain)
    except Exception as e:
        print("SCAN ERROR:", repr(e))
        raise HTTPException(status_code=500, detail=str(e))
