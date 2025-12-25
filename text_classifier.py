def predict(text: str) -> float:
    text = text.lower()
    keywords = [
        "airdrop", "claim", "reward", "bonus",
        "verify", "connect", "free", "gift",
        "wallet", "drain", "secure", "auth"
    ]
    hits = sum(1 for k in keywords if k in text)
    return min(1.0, hits * 0.12)
