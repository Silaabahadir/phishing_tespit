import re
from urllib.parse import urlparse
import tldextract
import whois
import requests

PHISHING_KEYWORDS = ["login", "verify", "update", "secure", "account", "bank", "signin", "confirm", "submit"]

def analyze_url(url):
    reasons = []
    score = 0

    # 1. URL uzunluğu
    if len(url) > 75:
        reasons.append("URL çok uzun.")
        score += 10

    # 2. Şüpheli karakterler
    if "@" in url or "-" in url or "//" in url[8:]:
        reasons.append("Şüpheli karakter içeriyor.")
        score += 10

    # 3. IP adresi kullanımı
    parsed = urlparse(url)
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", parsed.netloc):
        reasons.append("IP adresi doğrudan kullanılmış.")
        score += 20

    # 4. Phishing keyword kontrolü
    if any(keyword in url.lower() for keyword in PHISHING_KEYWORDS):
        reasons.append("Phishing anahtar kelimeleri içeriyor.")
        score += 30

    # 5. HTTPS kontrolü
    if not url.lower().startswith("https://"):
        reasons.append("HTTPS kullanılmıyor.")
        score += 10

    # 6. Çoklu alt domain kontrolü
    if url.count(".") > 3:
        reasons.append("Çok sayıda alt domain içeriyor.")
        score += 5

    # 7. Alan adının WHOIS bilgisi
    try:
        domain = tldextract.extract(url).registered_domain
        whois_info = whois.whois(domain)
        if whois_info.creation_date:
            from datetime import datetime
            if isinstance(whois_info.creation_date, list):
                created = whois_info.creation_date[0]
            else:
                created = whois_info.creation_date
            age_days = (datetime.now() - created).days
            if age_days < 180:
                reasons.append("Alan adı çok yeni (6 aydan az).")
                score += 15
    except Exception:
        reasons.append("Alan adı WHOIS bilgisi alınamadı.")
        score += 5

    # 8. Subdomain'de marka taklidi analizi
    netloc = parsed.netloc.lower()
    fake_brands = ["paypal", "apple", "google", "bank"]
    if any(brand in netloc and not netloc.endswith(f"{brand}.com") for brand in fake_brands):
        reasons.append("Subdomain içinde marka adı taklidi olabilir.")
        score += 15


    # 9. Domain'in . ile başlayıp bitmesi
    if netloc.startswith(".") or netloc.endswith("."):
        reasons.append("Domain tuzak yapıda başlıyor veya bitiyor.")
        score += 10

    return {
        "is_phishing": score >= 50,
        "score": score,
        "reasons": reasons
    }
