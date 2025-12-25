import time
from chain_api import (
    fetch_etherscan_txlist,
    fetch_internal,
    fetch_token_approvals
)
from scoring import analyze_wallet_logic

async def build_advanced_summary(address, chain="ethereum"):
    tx_raw = await fetch_etherscan_txlist(address, chain)

    if isinstance(tx_raw, dict):
        txs = tx_raw.get("result", [])
    elif isinstance(tx_raw, list):
        txs = tx_raw
    else:
        txs = []

    if not txs:
        return {
            "type": "wallet",
            "address": address,
            "score": 10,
            "label": "High Risk",
            "flags": ["NO_HISTORY"],
            "evidence": ["No transactions found"],
            "summary": {},
            "approvals": [],
            "ai": {
                "score": 0,
                "recommendation": "No history available"
            },
            "internal": {
                "internal_count": 0
            }
        }

    txs = sorted(txs, key=lambda x: int(x.get("timeStamp", 0)))

    wallet_age_days = int((time.time() - int(txs[0]["timeStamp"])) / 86400)
    last5 = txs[-5:]

    approvals = await fetch_token_approvals(address, chain)
    intern = await fetch_internal(address, chain)

    score, flags, evidence, ai_score, ai_rec = analyze_wallet_logic(
        "",
        address,
        txs,
        approvals
    )

    return {
        "type": "wallet",
        "address": address,
        "score": score,
        "label": "Low Risk" if score >= 65 else "Medium Risk" if score >= 40 else "High Risk",
        "flags": flags,
        "evidence": evidence,
        "summary": {
            "total_tx": len(txs),
            "wallet_age_days": wallet_age_days,
            "last5": last5
        },
        "approvals": approvals,
        "ai": {
            "score": ai_score,
            "recommendation": ai_rec
        },
        "internal": {
            "internal_count": len(intern)
        }
    }
