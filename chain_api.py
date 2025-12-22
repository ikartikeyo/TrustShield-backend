import httpx
import os

ETHERSCAN = os.getenv("ETHERSCAN_API_KEY")

BASE_V2 = {
    "ethereum": ("https://api.etherscan.io/v2/api", 1),
    "bsc": ("https://api.bscscan.com/v2/api", 56),
    "polygon": ("https://api.polygonscan.com/v2/api", 137)
}

async def _get(base, params):
    async with httpx.AsyncClient(timeout=20) as client:
        r = await client.get(base, params=params)
        try:
            return r.json()
        except:
            return {"result": []}

async def fetch_etherscan_txlist(address, chain="ethereum"):
    base, chain_id = BASE_V2.get(chain, BASE_V2["ethereum"])
    return await _get(base, {
        "chainid": chain_id,
        "module": "account",
        "action": "txlist",
        "address": address,
        "sort": "asc",
        "apikey": ETHERSCAN
    })

async def fetch_internal(address, chain="ethereum"):
    base, chain_id = BASE_V2.get(chain, BASE_V2["ethereum"])
    return await _get(base, {
        "chainid": chain_id,
        "module": "account",
        "action": "txlistinternal",
        "address": address,
        "apikey": ETHERSCAN
    })

async def fetch_token_approvals(address, chain="ethereum"):
    base, chain_id = BASE_V2.get(chain, BASE_V2["ethereum"])
    data = await _get(base, {
        "chainid": chain_id,
        "module": "account",
        "action": "tokentx",
        "address": address,
        "sort": "desc",
        "apikey": ETHERSCAN
    })

    approvals, seen = [], set()
    for t in data.get("result", []):
        key = (t.get("contractAddress"), t.get("to"))
        if key in seen:
            continue
        approvals.append({
            "contract": t.get("contractAddress"),
            "spender": t.get("to"),
            "tx": t.get("hash")
        })
        seen.add(key)
        if len(approvals) >= 10:
            break
    return approvals
