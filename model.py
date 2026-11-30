import math
import re
from urllib.parse import urlparse


def get_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    entropy = 0.0
    for ch in set(text):
        p = text.count(ch) / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_features(url: str) -> dict:
    parsed = urlparse(url.strip())
    domain = parsed.netloc or parsed.path.split("/")[0]
    return {
        "url_length": len(url),
        "domain_length": len(domain),
        "has_ip": 1 if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", domain) else 0,
        "count_dots": url.count("."),
        "count_hyphens": url.count("-"),
        "count_at": url.count("@"),
        "count_question": url.count("?"),
        "count_equal": url.count("="),
        "count_ampersand": url.count("&"),
        "count_slash": url.count("/"),
        "entropy": get_entropy(domain),
    }