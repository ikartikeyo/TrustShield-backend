from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from advanced_address_summary import build_advanced_summary
from text_classifier import predict

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

class ScanRequest(BaseModel):
    input: str
    chain: str = "ethereum"

@app.post("/api/scan")
async def scan(req: ScanRequest):
    if req.input.startswith("http"):
        ai = predict(req.input)
        return {
            "type": "url",
            "score": int((1 - ai) * 100),
            "ai": {
                "score": round(ai, 2),
                "recommendation": "Phishing detected" if ai > 0.6 else "Looks safe"
            }
        }
    return await build_advanced_summary(req.input, req.chain)
