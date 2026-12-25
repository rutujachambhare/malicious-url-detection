"""URL feature extraction. This module never visits the submitted URL."""
import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = (
    "login", "verify", "update", "secure", "account", "password",
    "signin", "banking", "confirm", "wallet", "invoice", "webscr"
)
FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "dot_count",
    "hyphen_count", "at_count", "question_count", "equal_count",
    "slash_count", "digit_count", "uses_https", "has_ip_address",
    "subdomain_count", "suspicious_word_count", "has_punycode",
    "has_port", "has_fragment", "percent_encoded_count"
]


def normalize_url(value: str) -> str:
    value = str(value).strip()
    if not value:
        raise ValueError("Please enter a URL.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.")
    if any(ch.isspace() for ch in value):
        raise ValueError("The URL cannot contain spaces.")
    return value


def extract_features(value: str) -> list:
    url = normalize_url(value)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        has_ip = 1
    except ValueError:
        has_ip = 0
