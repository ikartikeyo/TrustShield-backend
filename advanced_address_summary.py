# advanced_address_summary.py

from typing import Dict, Any
from scoring import analyze_wallet
from chain_api import fetch_internal


async def build_advanced_summary(address: str, chain="ethereum") -> Dict[str, Any]:
    base = await analyze_wallet(address, chain)

    internals = {}
    try:
        intern_raw = await fetch_internal(address, chain)
        intern = intern_raw.get("result") if isinstance(intern_raw, dict) else None
        if isinstance(intern, list):
            internals["internal_count"] = len(intern)
    except:
        internals = {}

    base["internal"] = internals
    base["message"] = "Advanced wallet summary generated"

    return base
