import whois, datetime, re

def get_domain(url):
    return url.replace("https://","").replace("http://","").split("/")[0]

def domain_age_days(domain):
    try:
        w = whois.whois(domain)
        d = w.creation_date
        if isinstance(d, list): d = d[0]
        return (datetime.datetime.now() - d).days
    except:
        return None

def lookalike_score(domain):
    score = 0
    brands = ["binance","metamask","trustwallet","etherscan"]
    for b in brands:
        if b in domain and domain != b:
            score += 0.4
    if re.search(r"\d{3,}", domain):
        score += 0.2
    return min(score,1.0)
