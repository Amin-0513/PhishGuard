"""Fetch a suspicious page *as text only* (never executes JS, never renders).

SSRF protection: every redirect hop is resolved and rejected if it points to a private,
loopback, link-local or reserved address. Response size and redirect count are capped.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

from ..config import load
from ..log import get_logger

log = get_logger("tools.fetch")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36"


def _blocked(host: str) -> str | None:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return "DNS resolution failed"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return f"blocked non-public address {ip}"
    return None


def fetch(url: str) -> dict:
    cfg = load()["tools"]["fetch_page"]
    res = {"url": url, "final_url": url, "status": None, "redirects": [], "html": "", "content_type": "",
           "error": None}
    if not cfg.get("enabled", True):
        res["error"] = "disabled"
        return res
    max_bytes = int(cfg.get("max_bytes", 1_000_000))
    current = url
    try:
        for _ in range(int(cfg.get("max_redirects", 5)) + 1):
            p = urlparse(current)
            if p.scheme not in ("http", "https") or not p.hostname:
                res["error"] = "unsupported URL"
                return res
            if cfg.get("block_private_ips", True) and (why := _blocked(p.hostname)):
                res["error"] = why
                return res
            r = requests.get(current, timeout=cfg.get("timeout_sec", 8), allow_redirects=False, stream=True,
                             headers={"User-Agent": UA, "Accept": "text/html,*/*;q=0.8"})
            res["status"] = r.status_code
            if r.is_redirect and r.headers.get("Location"):
                nxt = urljoin(current, r.headers["Location"])
                res["redirects"].append(nxt)
                r.close()
                current = nxt
                continue
            res["final_url"] = current
            res["content_type"] = r.headers.get("Content-Type", "")
            if "html" in res["content_type"] or "text" in res["content_type"] or not res["content_type"]:
                body = b""
                for chunk in r.iter_content(65536):
                    body += chunk
                    if len(body) >= max_bytes:
                        break
                res["html"] = body[:max_bytes].decode(r.encoding or "utf-8", errors="replace")
            r.close()
            return res
        res["error"] = "too many redirects"
    except requests.RequestException as e:
        res["error"] = type(e).__name__
    return res
