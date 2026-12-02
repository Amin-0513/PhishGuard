"""WHOIS lookup for domain age / registrar (cached)."""
from __future__ import annotations

import concurrent.futures as cf
from datetime import datetime, timezone

from .. import store
from ..config import load
from ..log import get_logger

log = get_logger("tools.whois")


def _first(v):
    return v[0] if isinstance(v, (list, tuple)) and v else v


def lookup(domain: str) -> dict:
    cfg = load()["tools"]["whois"]
    if not cfg.get("enabled", True) or not domain:
        return {"domain": domain, "error": "disabled"}
    key = f"whois:{domain}"
    if (hit := store.cache_get(key)) is not None:
        return hit
    import whois  # python-whois

    try:
        with cf.ThreadPoolExecutor(1) as ex:
            w = ex.submit(whois.whois, domain).result(timeout=cfg.get("timeout_sec", 6))
        created = _first(w.get("creation_date"))
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - created).days
        else:
            created, age = None, None
        res = {"domain": domain, "created": created.isoformat() if created else None, "age_days": age,
               "registrar": str(_first(w.get("registrar")) or ""), "country": str(_first(w.get("country")) or ""),
               "error": None}
    except Exception as e:  # noqa: BLE001 - whois servers are unreliable
        log.info(f"whois failed for {domain}: {type(e).__name__}")
        res = {"domain": domain, "created": None, "age_days": None, "registrar": "", "country": "",
               "error": type(e).__name__}
    store.cache_set(key, res, cfg.get("cache_ttl_h", 168) if not res["error"] else 1)
    return res
