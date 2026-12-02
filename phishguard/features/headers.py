"""Header-based signals: SPF/DKIM/DMARC results, Reply-To / Return-Path mismatch, spoofing."""
from __future__ import annotations

import difflib
import re
from email.utils import parseaddr

from ..schemas import HeaderFlags, ParsedEmail
from .links import BRANDS, registered_domain

_AUTH_RE = {k: re.compile(rf"\b{k}\s*=\s*(\w+)", re.I) for k in ("spf", "dkim", "dmarc")}
_SPF_HDR = re.compile(r"^\s*(\w+)", re.I)
_ORG_WORDS = re.compile(r"\b(bank|banking|security|secure|support|service|services|system|systems|team|cloud|admin|"
                        r"administrator|account|accounts|billing|helpdesk|help desk|it desk|department|official|"
                        r"verification|payments?|wallet|customer care|notification|alert|portal|hr|payroll)\b", re.I)
FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "icloud.com", "proton.me",
            "protonmail.com", "gmx.com", "yandex.com", "mail.com"}


def _dom(addr: str) -> str:
    return registered_domain(addr.rsplit("@", 1)[-1].lower()) if "@" in addr else ""


def analyse(email: ParsedEmail) -> HeaderFlags:
    hf = HeaderFlags()
    ar = email.auth_results or ""
    for k, rx in _AUTH_RE.items():
        m = rx.search(ar)
        if m:
            setattr(hf, k, m.group(1).lower())
    if hf.spf == "none" and email.headers.get("Received-SPF"):
        m = _SPF_HDR.match(email.headers["Received-SPF"])
        if m:
            hf.spf = m.group(1).lower()
    for k in ("spf", "dkim", "dmarc"):
        if getattr(hf, k) in ("fail", "softfail", "permerror"):
            hf.flags.append(f"{k.upper()} {getattr(hf, k)}")

    sender_dom = _dom(email.sender_address)
    if email.reply_to:
        rdoms = {_dom(a.strip()) for a in email.reply_to.split(",") if a.strip()}
        if sender_dom and rdoms and sender_dom not in rdoms:
            hf.reply_to_mismatch = True
            hf.flags.append(f"Reply-To domain ({', '.join(sorted(rdoms))}) differs from sender ({sender_dom})")
    rp = _dom(email.return_path)
    if rp and sender_dom and rp != sender_dom:
        hf.return_path_mismatch = True
        hf.flags.append(f"Return-Path domain ({rp}) differs from sender ({sender_dom})")

    display = parseaddr(email.sender)[0].lower()
    embedded = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", display)
    if embedded and _dom(embedded.group(0)) != sender_dom:
        hf.display_name_spoof = True
        hf.flags.append(f"display name contains a different address ({embedded.group(0)})")
    words = set(re.findall(r"[a-z0-9]+", display))
    brand = next((b for b in BRANDS if b in words or (len(b) >= 5 and b in display.replace(" ", ""))), None)
    if brand and sender_dom and brand not in sender_dom:
        hf.display_name_spoof = True
        hf.flags.append(f"display name claims '{brand}' but sender domain is {sender_dom}"
                        + (" (free-mail account)" if sender_dom in FREEMAIL else ""))

    if sender_dom in FREEMAIL and not hf.display_name_spoof and _ORG_WORDS.search(display):
        hf.display_name_spoof = True
        hf.flags.append(f"organisation-style name '{parseaddr(email.sender)[0][:40]}' sent from a personal "
                        f"{sender_dom} account")

    label = sender_dom.split(".")[0] if sender_dom else ""
    if label and label not in BRANDS:
        for part in dict.fromkeys([label, *label.split("-")]):
            norm = part.translate(str.maketrans("01345", "oleas")).replace("rn", "m").replace("vv", "w")
            b = next((b for b in BRANDS if norm == b or (len(b) >= 5 and len(part) >= 5
                      and difflib.SequenceMatcher(None, part, b).ratio() >= 0.83)), None)
            if b:
                hf.lookalike_domain = b
                hf.flags.append(f"sender domain {sender_dom} looks like '{b}'")
                break
    return hf
