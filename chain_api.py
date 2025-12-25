import os
import httpx
from dotenv import load_dotenv
load_dotenv()

ETHERSCAN_KEY = os.getenv("ETHERSCAN_API_KEY")
BASE_URL = "https://api.etherscan.io/v2/api"

CHAIN_ID_MAP = {
    "ethereum": 1,
    "bsc": 56,
    "polygon": 137,
    "arbitrum": 42161
}

def _chainid(chain):
    return CHAIN_ID_MAP.get(chain, 1)

async def fetch_etherscan_txlist(address, chain):
    params = {
        "chainid": _chainid(chain),
        "module": "account",
        "action": "txlist",
        "address": address,
        "sort": "asc",
        "apikey": ETHERSCAN_KEY
    }
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(BASE_URL, params=params)
        return r.json().get("result", [])

async def fetch_internal(address, chain):
    params = {
        "chainid": _chainid(chain),
        "module": "account",
        "action": "txlistinternal",
        "address": address,
        "apikey": ETHERSCAN_KEY
    }
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(BASE_URL, params=params)
        return r.json().get("result", [])

async def fetch_token_approvals(address, chain):
    params = {
        "chainid": _chainid(chain),
        "module": "account",
        "action": "tokentx",
        "address": address,
        "apikey": ETHERSCAN_KEY
    }

    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(BASE_URL, params=params)
        data = r.json().get("result", [])

    approvals = []
    for t in data:
        approvals.append({
            "contract": t.get("contractAddress"),
            "spender": t.get("to"),
            "tx": t.get("hash")
        })

    return approvals
