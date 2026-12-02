"""Link extraction, redirector unwrapping and lexical URL heuristics."""
from __future__ import annotations

import html as html_lib
import ipaddress
import re
from urllib.parse import parse_qs, unquote, urlparse

import tldextract

from ..schemas import LinkInfo, ParsedEmail

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())  # bundled snapshot, no network
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.I)
HREF_RE = re.compile(r"<a\b[^>]*?href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a\s*>", re.I | re.S)
DEFANGED_RE = re.compile(r"hxxps?(?:\[:\]|:)//[^\s<>\"'()]+|\b[\w-]+(?:\[\.\]|\(\.\))[\w.\[\]()/-]+[^\s<>\"']*", re.I)
FORM_RE = re.compile(r"<form\b[^>]*?action\s*=\s*[\"']([^\"']+)[\"']", re.I)
TAG_RE = re.compile(r"<[^>]+>")

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id"}
SUSPICIOUS_TLDS = {"xyz", "top", "zip", "mov", "click", "link", "work", "gq", "tk", "ml", "cf", "ga", "icu", "rest",
                   "cam", "support", "live", "online", "site", "buzz", "monster", "country", "kim", "loan", "ru"}
BRANDS = {"paypal", "apple", "microsoft", "office365", "outlook", "google", "gmail", "amazon", "netflix", "facebook",
          "instagram", "whatsapp", "linkedin", "dhl", "fedex", "ups", "usps", "wellsfargo", "chase", "bankofamerica",
          "hbl", "meezan", "jazzcash", "easypaisa", "binance", "coinbase", "dropbox", "docusign", "adobe", "steam"}
LURE_WORDS = ("login", "signin", "verify", "account", "secure", "update", "confirm", "password", "banking",
              "wallet", "suspend", "unlock", "billing", "invoice", "webscr")


# Heuristics that are real phishing red flags. Others ("very long URL", "credential-lure keyword", "no HTTPS")
# fire on ordinary marketing / tracking links, so they are shown but do not add risk on their own.
STRONG_MARKERS = ("raw IP", "'@' in URL", "punycode", "high-abuse TLD", "brand '", "link text shows", "URL shortener")
# Domains that legitimately belong to the same organisation as the sender.
ALIASES = [
    {"google.com", "c.gle", "goo.gl", "g.co", "youtube.com", "youtu.be", "gstatic.com", "googleusercontent.com",
     "withgoogle.com", "android.com", "googleapis.com", "gmail.com"},
    {"microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoftonline.com", "aka.ms",
     "sharepoint.com", "bing.com", "linkedin.com"},
    {"facebook.com", "fb.com", "fb.me", "instagram.com", "whatsapp.com", "meta.com", "facebookmail.com"},
    {"amazon.com", "amazon.in", "amzn.to", "a.co", "aws.amazon.com", "amazonaws.com"},
    {"apple.com", "icloud.com", "apple.news", "itunes.com"},
    {"x.com", "twitter.com", "t.co"},
]


def is_strong(h: str) -> bool:
    return any(m in h for m in STRONG_MARKERS)


def _label(reg: str) -> str:
    return _EXTRACT(reg).domain if reg else ""


def first_party(link_reg: str, sender_reg: str) -> bool:
    """Is the link on the sender's own organisation's domain?"""
    if not link_reg or not sender_reg:
        return False
    if link_reg == sender_reg:
        return True
    a, b = _label(link_reg), _label(sender_reg)
    if min(len(a), len(b)) >= 5 and (a.startswith(b) or b.startswith(a)):  # researchgate.net vs researchgatemail.net
        return True
    return any(link_reg in s and sender_reg in s for s in ALIASES)


def effective_prob(p: float | None, heur: list[str], is_first_party: bool, sender_ok: bool) -> float:
    """Adjust the URL-only model score. The model was trained on URL + page text; on a bare URL it over-flags long
    tracking links, so a URL-only score is trusted fully only when a strong red flag corroborates it."""
    p = p or 0.0
    if is_first_party and sender_ok:
        return round(p * 0.1, 4)          # verified sender linking to its own domain
    soft_for_verified = ("URL shortener", "link text shows")  # normal in legit newsletters
    if any(is_strong(h) and not (sender_ok and h.startswith(soft_for_verified)) for h in heur):
        return round(p, 4)                # corroborated by a real red flag
    return round(p * (0.5 if sender_ok else 0.8), 4)


def registered_domain(host: str) -> str:
    ext = _EXTRACT(host or "")
    return ext.top_domain_under_public_suffix if hasattr(ext, "top_domain_under_public_suffix") else ext.registered_domain


def _normalise(url: str) -> str:
    url = html_lib.unescape(url.strip()).rstrip(".,;:!?'\")]>")
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def unwrap(url: str) -> tuple[str, str]:
    """Return (target, original) for known redirectors/safelinks; ('url','') when not wrapped."""
    try:
        p = urlparse(url)
    except ValueError:
        return url, ""
    host = (p.hostname or "").lower()
    q = parse_qs(p.query)
    key = None
    if host.endswith("safelinks.protection.outlook.com"):
        key = "url"
    elif host in ("www.google.com", "google.com") and p.path == "/url":
        key = "q" if "q" in q else "url"
    elif host in ("l.facebook.com", "lm.facebook.com"):
        key = "u"
    if key and q.get(key):
        return unquote(q[key][0]), url
    return url, ""


def heuristics(url: str, display_text: str = "") -> list[str]:
    hits: list[str] = []
    try:
        p = urlparse(url)
    except ValueError:
        return ["unparseable URL"]
    host = (p.hostname or "").lower()
    ext = _EXTRACT(host)
    reg = registered_domain(host)
    try:
        ipaddress.ip_address(host)
        hits.append("raw IP address as host")
    except ValueError:
        pass
    if p.scheme == "http":
        hits.append("no HTTPS")
    if "@" in p.netloc:
        hits.append("'@' in URL authority (credential trick)")
    if "xn--" in host:
        hits.append("punycode / IDN host")
    if ext.suffix.split(".")[-1] in SUSPICIOUS_TLDS:
        hits.append(f"high-abuse TLD .{ext.suffix}")
    if host.count(".") >= 4:
        hits.append("many subdomain levels")
    if len(url) > 120:
        hits.append("very long URL")
    if reg in SHORTENERS:
        hits.append("URL shortener")
    if host.count("-") >= 3:
        hits.append("many hyphens in host")
    labels = set(re.split(r"[.-]", host))
    flat = host.replace("-", "").replace(".", "")
    brand_in_host = next((b for b in BRANDS if b in labels or (len(b) >= 5 and b in flat)), None)
    if brand_in_host and not ext.domain.startswith(brand_in_host):
        hits.append(f"brand '{brand_in_host}' used outside its own domain")
    if any(w in url.lower() for w in LURE_WORDS):
        hits.append("credential-lure keyword in URL")
    shown = URL_RE.search(display_text or "")
    if shown:
        shown_host = (urlparse(_normalise(shown.group(0))).hostname or "").lower()
        if shown_host and registered_domain(shown_host) != reg:
            hits.append(f"link text shows {shown_host} but points to {host}")
    return hits


def extract_links(email: ParsedEmail, limit: int = 15) -> list[LinkInfo]:
    found: dict[str, LinkInfo] = {}

    def add(raw: str, text: str, source: str) -> None:
        raw = _normalise(raw)
        if not raw.lower().startswith(("http://", "https://")):
            return
        target, original = unwrap(raw)
        if target in found:
            return
        host = (urlparse(target).hostname or "").lower()
        found[target] = LinkInfo(url=target, display_text=text[:200], domain=host, registered_domain=registered_domain(host),
                                 source=source, unwrapped_from=original, heuristics=heuristics(target, text))

    for href, inner in HREF_RE.findall(email.html or ""):
        add(href, html_lib.unescape(TAG_RE.sub(" ", inner)).strip(), "href")
    for action in FORM_RE.findall(email.html or ""):
        add(action, "", "form")
    for m in URL_RE.findall(email.text or ""):
        add(m, "", "text")
    # Defanged URLs (hxxp://evil[.]com) are not clickable, but they still show what the sender wants you to visit.
    for m in DEFANGED_RE.findall(f"{email.text}\n{email.html}"):
        refanged = re.sub(r"^hxxp", "http", m, flags=re.I).replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
        if not refanged.lower().startswith(("http://", "https://")):
            refanged = "http://" + refanged
        if refanged not in found:
            add(refanged, "", "defanged")
            if refanged in found:
                found[refanged].heuristics.append("defanged (hxxp / [.]) link written in the message")
    return list(found.values())[:limit]
