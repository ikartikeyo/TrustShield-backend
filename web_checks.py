import whois
import time

def get_domain(url: str):
    return url.replace("https://","").replace("http://","").split("/")[0]

def domain_age_days(domain):
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if not created:
            return None
        return int((time.time() - created.timestamp()) / 86400)
    except:
        return None

def lookalike_score(domain):
    suspicious = ["binance", "metamask", "trustwallet"]
    return 0.6 if any(k in domain for k in suspicious) else 0.0
