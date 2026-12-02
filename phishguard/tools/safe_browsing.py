"""Google Safe Browsing v4 Lookup API (optional; skipped when no key is configured)."""
from __future__ import annotations

import requests

from .. import store
from ..config import load, secret
from ..log import get_logger

log = get_logger("tools.safebrowsing")
API = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
THREATS = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]


def available() -> bool:
    cfg = load()["tools"]["safe_browsing"]
    return bool(cfg.get("enabled", True) and secret(cfg.get("api_key_env")))


def check(urls: list[str]) -> dict:
    """Return {"checked": bool, "matches": {url: [threat types]}, "error": str|None}."""
    cfg = load()["tools"]["safe_browsing"]
    key = secret(cfg.get("api_key_env"))
    if not cfg.get("enabled", True) or not key:
        return {"checked": False, "matches": {}, "error": "no API key configured"}
    matches: dict[str, list[str]] = {}
    todo = []
    for u in dict.fromkeys(urls):
        hit = store.cache_get(f"gsb:{u}")
        if hit is None:
            todo.append(u)
        elif hit:
            matches[u] = hit
    if todo:
        body = {"client": {"clientId": "phishguard-ai", "clientVersion": "1.0"},
                "threatInfo": {"threatTypes": THREATS, "platformTypes": ["ANY_PLATFORM"],
                               "threatEntryTypes": ["URL"], "threatEntries": [{"url": u} for u in todo[:500]]}}
        try:
            r = requests.post(API, params={"key": key}, json=body, timeout=8)
            r.raise_for_status()
            found: dict[str, list[str]] = {}
            for m in r.json().get("matches", []):
                found.setdefault(m["threat"]["url"], []).append(m["threatType"])
            for u in todo:
                store.cache_set(f"gsb:{u}", found.get(u, []), cfg.get("cache_ttl_h", 6))
            matches.update(found)
        except requests.RequestException as e:
            log.info(f"safe browsing failed: {type(e).__name__}")
            return {"checked": False, "matches": matches, "error": type(e).__name__}
    return {"checked": True, "matches": matches, "error": None}
