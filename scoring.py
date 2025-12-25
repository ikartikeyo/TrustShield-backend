import json, os, time
from text_classifier import predict

BLACKLIST_PATH = os.getenv("BLACKLIST_PATH", "malicious.json")

blacklisted = set()
if os.path.exists(BLACKLIST_PATH):
    with open(BLACKLIST_PATH) as f:
        blacklisted = set(a.lower() for a in json.load(f)["blacklisted"])

def analyze_wallet_logic(input_text, address, txs, approvals):
    addr = address.lower()
    score = 100
    flags = []
    evidence = []

    if not txs:
        return 10, ["NO_HISTORY"], ["No transactions found"], 0.0, "No history available"

    if addr in blacklisted:
        return 0, ["BLACKLISTED"], ["Known scam wallet"], 1.0, "Confirmed malicious wallet"

    try:
        first_ts = int(txs[0].get("timeStamp", 0))
    except:
        first_ts = 0

    age_days = (time.time() - first_ts) / 86400 if first_ts else 0

    if age_days < 3:
        score -= 25
        flags.append("VERY_NEW_WALLET")
    elif age_days < 14:
        score -= 15
        flags.append("NEW_WALLET")
    elif age_days > 365:
        score += 5
        evidence.append("Wallet age > 1 year")

    if age_days < 7:
        score = min(score, 65)

    burst = 0
    for i in range(1, len(txs)):
        try:
            if int(txs[i]["timeStamp"]) - int(txs[i - 1]["timeStamp"]) < 90:
                burst += 1
        except:
            continue

    if len(txs) < 50 and burst >= 3:
        score -= burst * 5
        flags.append("TX_BURST_ACTIVITY")
        evidence.append(f"{burst} rapid txs in low-volume wallet")

    elif len(txs) >= 200 and burst >= 10:
        score -= min(20, burst)
        flags.append("HIGH_VOLUME_BURST")

    dust = 0
    for t in txs:
        try:
            if int(t.get("value", "0")) < 10**13:
                dust += 1
        except:
            continue

    if dust >= 5:
        score -= min(20, dust * 2)
        flags.append("DUST_ACTIVITY")

    parties = set()
    for t in txs:
        if t.get("from"):
            parties.add(t["from"].lower())
        if t.get("to"):
            parties.add(t["to"].lower())

    party_count = len(parties)
    tx_count = len(txs)

    if tx_count >= 20:
        diversity_ratio = party_count / tx_count

        if party_count <= 3 and tx_count >= 50:
            score -= 35
            flags.append("LOW_COUNTERPARTY_DIVERSITY")
            evidence.append("High transaction volume with very few counterparties")

        elif party_count <= 5 and age_days < 180:
            score -= 20
            flags.append("LOW_COUNTERPARTY_DIVERSITY")
            evidence.append("Limited counterparty diversity for wallet age")

        elif party_count >= 30 and diversity_ratio >= 0.4:
            score += 10
            evidence.append("Strong counterparty diversity")

    incoming = 0
    outgoing = 0

    for t in txs:
        try:
            val = int(t.get("value", "0"))
            if t.get("to", "").lower() == addr:
                incoming += val
            if t.get("from", "").lower() == addr:
                outgoing += val
        except:
            continue

    if incoming > 0 and outgoing == 0:
        score -= 25
        flags.append("NO_OUTGOING_FUNDS")
    elif outgoing > incoming * 5:
        score -= 20
        flags.append("DRAINER_PATTERN")
    elif incoming > outgoing * 5:
        score -= 15
        flags.append("VALUE_SINK")

    ai_score = 0.0
    try:
        ai_score = predict(input_text)
    except:
        ai_score = 0.0

    if ai_score > 0.6:
        score -= 25
        flags.append("AI_CONFIRMED_RISK")
        evidence.append("AI detected phishing / scam keywords")

    if len(flags) >= 3:
        score = min(score, 35)
        flags.append("MULTI_SIGNAL_RISK")

    score = max(0, min(score, 100))

    if score >= 80:
        rec = "Wallet appears safe with strong and consistent on-chain behavior."
    elif score >= 55:
        rec = "Wallet shows mixed activity. Review transactions before interacting."
    elif score >= 30:
        rec = "High-risk wallet. Multiple suspicious patterns detected."
    else:
        rec = "Critical risk wallet. Interaction strongly discouraged."

    return score, flags, evidence, round(ai_score, 2), rec
def honeypot_static_check(transfers):
    flags = []
    sells = [t for t in transfers if t.get("from")]
    buys = [t for t in transfers if t.get("to")]

    if len(buys) >= 3 and len(sells) == 0:
        flags.append("HONEYPOT_BUY_ONLY")

    return flags
def liquidity_lock_heuristic(transfers):
    flags = []
    lp_moves = [t for t in transfers if "LP" in (t.get("tokenSymbol") or "")]

    if lp_moves and all(t["to"] == "0x000000000000000000000000000000000000dead" for t in lp_moves):
        flags.append("LIQUIDITY_BURNED")

    if not lp_moves:
        flags.append("NO_LIQUIDITY_LOCK")

    return flags
def tax_inference(transfers):
    flags = []
    values = [float(t.get("value", 0)) for t in transfers]

    if values:
        avg = sum(values) / len(values)
        if max(values) < avg * 0.7:
            flags.append("HIGH_TRANSFER_TAX")

    return flags
def bridge_drain_heuristic(txs):
    flags = []
    large_outflows = [
        t for t in txs
        if float(t.get("value", 0)) > 100 and t.get("to")
    ]

    if len(large_outflows) >= 3:
        flags.append("BRIDGE_DRAIN_PATTERN")

    return flags
def mev_sandwich_heuristic(txs):
    flags = []
    if len(txs) < 3:
        return flags

    for i in range(1, len(txs) - 1):
        if (
            txs[i-1]["from"] == txs[i+1]["from"]
            and txs[i]["from"] != txs[i-1]["from"]
        ):
            flags.append("MEV_SANDWICH_PATTERN")
            break

    return flags

