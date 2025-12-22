# scoring.py

import time
import json
import os
from typing import Dict, Any

from chain_api import fetch_etherscan_txlist, fetch_internal, fetch_token_approvals
from text_classifier import predict as ai_predict


BLACKLIST_PATH = os.getenv("BLACKLIST_PATH", "malicious.json")

blacklisted = set()
if os.path.exists(BLACKLIST_PATH):
    try:
        with open(BLACKLIST_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            blacklisted = set(a.lower() for a in data.get("blacklisted", []))
    except:
        blacklisted = set()


SUSPICIOUS_PREFIXES = ["0x00000", "0x11111", "0xdead"]


def _safe_int(x, default=0):
    try:
        return int(x)
    except:
        return default


def _short_tx(tx):
    return {
        "hash": tx.get("hash"),
        "from": tx.get("from"),
        "to": tx.get("to"),
        "timeStamp": tx.get("timeStamp"),
        "value": tx.get("value"),
    }


def generate_recommendation(score: int, flags: list) -> str:
    if "BLACKLISTED" in flags:
        return (
            "🚨 This wallet is confirmed malicious and appears in scam databases. "
            "Do NOT interact with this address."
        )

    if score <= 15:
        return (
            "🚨 Extremely high risk wallet. "
            "Strong indicators of scam or phishing activity detected. "
            "Do NOT send funds or approve transactions."
        )

    if score <= 35:
        return (
            "⚠️ High risk wallet. "
            "Multiple red flags detected. "
            "Avoid interacting unless you fully understand the risks."
        )

    if score <= 55:
        return (
            "⚠️ Medium risk wallet. "
            "This address shows suspicious or unclear behavior. "
            "Proceed with caution and limit exposure."
        )

    if score <= 75:
        return (
            "ℹ️ Moderately safe wallet. "
            "No critical scam indicators found, but the address is not verified."
        )

    return (
        "✅ Low risk wallet. "
        "No major scam indicators detected based on on-chain analysis."
    )


async def analyze_wallet(address: str, chain="ethereum") -> Dict[str, Any]:
    addr = address.strip().lower()

    if addr in blacklisted:
        flags = ["BLACKLISTED"]
        return {
            "type": "wallet",
            "address": address,
            "score": 0,
            "label": "High Risk (BLACKLISTED)",
            "flags": flags,
            "evidence": ["Address found in known scam blacklist"],
            "summary": {},
            "approvals": [],
            "ai_recommendation": generate_recommendation(0, flags),
        }

    for p in SUSPICIOUS_PREFIXES:
        if addr.startswith(p):
            flags = ["VANITY_PREFIX"]
            return {
                "type": "wallet",
                "address": address,
                "score": 5,
                "label": "High Risk (Vanity Scam)",
                "flags": flags,
                "evidence": [f"Suspicious vanity prefix detected: {p}"],
                "summary": {},
                "approvals": [],
                "ai_recommendation": generate_recommendation(5, flags),
            }

    tx_raw = await fetch_etherscan_txlist(address, chain)
    txs = tx_raw.get("result", []) if isinstance(tx_raw, dict) else []

    if not isinstance(txs, list) or len(txs) == 0:
        flags = ["NO_HISTORY"]
        return {
            "type": "wallet",
            "address": address,
            "score": 15,
            "label": "High Risk",
            "flags": flags,
            "evidence": ["No transaction history found"],
            "summary": {},
            "approvals": [],
            "ai_recommendation": generate_recommendation(15, flags),
        }

    txs.sort(key=lambda x: _safe_int(x.get("timeStamp")))
    first_ts = _safe_int(txs[0].get("timeStamp"))
    age_days = max(1, int((time.time() - first_ts) / 86400))

    approvals = await fetch_token_approvals(address, chain) or []

    score = 100
    flags = []
    evidence = []

    if age_days < 7:
        score -= 40
        flags.append("VERY_NEW_WALLET")
        evidence.append(f"Wallet age is only {age_days} days")

    if len(approvals) > 5:
        score -= 35
        flags.append("MANY_APPROVALS")
        evidence.append(f"{len(approvals)} active token approvals detected")

    try:
        ai_score = ai_predict(address)
    except:
        ai_score = 0.0

    if ai_score > 0.7:
        score -= 50
        flags.append("AI_HIGH_RISK")
        evidence.append(f"AI model flagged scam probability: {ai_score:.2f}")

    score = max(0, min(100, score))
    label = "Low Risk" if score >= 70 else "Medium Risk" if score >= 40 else "High Risk"

   
    return {
        "type": "wallet",
        "address": address,
        "score": score,
        "label": label,
        "flags": flags,
        "evidence": evidence,
        "summary": {
            "age_days": age_days,
            "total_tx": len(txs),
            "last5": [_short_tx(t) for t in txs[-5:]],
        },
        "approvals": approvals,
        "ai_recommendation": generate_recommendation(score, flags),
    }
