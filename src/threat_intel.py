"""Optional VirusTotal lookup. Requires an API key and sends the URL to VirusTotal."""
import base64
import requests


def virustotal_lookup(url: str, api_key: str, timeout: int = 15) -> dict:
    if not api_key:
        return {"status": "not_configured", "message": "VirusTotal API key not configured."}
    # VirusTotal identifies a URL by its URL-safe base64 representation without '=' padding.
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key}, timeout=timeout
        )
        if response.status_code == 404:
            return {"status": "not_found", "message": "No existing VirusTotal report was found."}
        if response.status_code == 401:
            return {"status": "error", "message": "VirusTotal rejected the API key."}
        if response.status_code == 429:
            return {"status": "error", "message": "VirusTotal rate limit reached. Try again later."}
        response.raise_for_status()
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "status": "found", "stats": stats,
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "message": "Existing VirusTotal report retrieved."
        }
    except requests.RequestException as exc:
        return {"status": "error", "message": f"Threat-intelligence lookup failed: {exc.__class__.__name__}."}
