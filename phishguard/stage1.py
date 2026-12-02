"""Stage 1: fast local analysis (no network) - spam model, URL model, header + URL heuristics."""
from __future__ import annotations

import re
import time

from .config import load
from .features import headers as header_feats
from .features.headers import FREEMAIL
from .features.links import effective_prob, extract_links, first_party, is_strong, registered_domain
from .ml import models
from .schemas import MLResult, ParsedEmail


def run(email: ParsedEmail) -> MLResult:
    cfg = load()
    t = {}
    t0 = time.perf_counter()
    text = f"{email.subject}\n{email.text}"
    spam = models.spam_prob(text)
    t["spam_ms"] = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    links = extract_links(email, cfg["models"].get("max_links_per_email", 15))
    t["links_ms"] = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    for link, p in zip(links, models.phish_probs([(lk.url, "") for lk in links])):
        link.phish_prob = round(p, 4)
    t["phish_ms"] = (time.perf_counter() - t0) * 1000

    hf = header_feats.analyse(email)
    sender_ok = sender_verified(hf, email.sender_domain)
    sender_reg = registered_domain(email.sender_domain)
    for lk in links:
        lk.first_party = first_party(lk.registered_domain, sender_reg)
        lk.effective_prob = effective_prob(lk.phish_prob, lk.heuristics, lk.first_party, sender_ok)
    strong = {h.split(":")[0] for lk in links if not (lk.first_party and sender_ok)
              for h in lk.heuristics if is_strong(h)}
    return MLResult(
        spam_prob=round(spam, 4),
        spam_label="Spam" if spam >= cfg["thresholds"]["spam"] else "Ham",
        links=links,
        max_phish_prob=max((lk.effective_prob or 0.0 for lk in links), default=0.0),
        header=hf,
        url_heuristic_hits=len(strong),
        sender_authenticated=sender_ok,
        content_lures=content_lures(email),
        n_attachments=len(email.attachments),
        body_words=len(re.findall(r"\w+", f"{email.subject} {email.text}")),
        timings_ms={k: round(v, 1) for k, v in t.items()},
    )


def sender_verified(hf, sender_domain: str = "") -> bool:
    """Gmail confirmed the From domain (DMARC pass, or SPF+DKIM pass), it is an organisation's own domain (not a
    free-mail account anyone can register), and nothing looks spoofed."""
    authed = hf.dmarc == "pass" or (hf.dkim == "pass" and hf.spf == "pass")
    free = registered_domain(sender_domain) in FREEMAIL
    return authed and not free and not (hf.display_name_spoof or hf.lookalike_domain or hf.reply_to_mismatch)


_LURES = {
    "urgency": re.compile(r"\bwithin \d+ ?(hours?|hrs?|days?)\b|\burgent(ly)?\b|\bimmediately\b|\bact now\b|"
                          r"\bfinal (notice|warning|reminder)\b|\bexpires? (today|soon|in \d+)", re.I),
    "threat of loss": re.compile(r"\b(suspend(ed|sion)?|locked|deactivat\w*|terminat\w*|permanent(ly)? clos\w*|"
                                 r"closure|restricted|disabled|frozen|legal action|penalt(y|ies))\b", re.I),
    "credential / payment request": re.compile(
        r"\b(verify|confirm|validate|re-?activate|unlock|restore)\s+(your\s+)?(identity|account|information|details|"
        r"password|login|credentials|payment|billing)\b|\b(update|re-?enter|provide)\s+(your\s+)?(payment|billing|"
        r"card|bank|password|credentials|login)\b|\bsign[- ]?in to (avoid|prevent|restore|keep)\b", re.I),
    "prize / money bait": re.compile(r"\b(you('ve| have) won|winner|lottery|claim (your|the|now)|processing fee|"
                                     r"wire transfer|gift ?card|inheritance|unclaimed)\b", re.I),
    "generic greeting": re.compile(r"^\W*dear (customer|user|client|member|valued|account ?holder|sir/madam)\b",
                                   re.I | re.M),
}


def content_lures(email: ParsedEmail) -> list[str]:
    """Social-engineering patterns in subject + body (one entry per category found)."""
    text = f"{email.subject}\n{email.text[:20000]}"
    found = [name for name, rx in _LURES.items() if rx.search(text)]
    if any(_DANGEROUS_EXT.search(a.filename or "") for a in email.attachments):
        found.append("dangerous attachment")  # executable / script / macro / disk-image / shortcut file
    return found


_DANGEROUS_EXT = re.compile(r"\.(exe|scr|js|jse|vbs|vbe|hta|bat|cmd|ps1|msi|wsf|jar|cpl|pif|com|lnk|url|iso|img|"
                            r"vhdx?|docm|xlsm|pptm|dotm|xlam|one|html?|svg)\s*$", re.I)


def needs_investigation(ml: MLResult) -> bool:
    cfg = load()
    mode = cfg["agents"].get("run_when", "flagged_or_uncertain")
    if mode == "always":
        return True
    if mode == "never":
        return False
    lo = cfg["thresholds"]["uncertain_band"][0]
    if not ml.has_payload and not ml.header.auth_fail:
        return False  # nothing to click, open or act on -> fast verdict, no agents needed
    return (ml.spam_signal >= lo or ml.max_phish_prob >= lo or ml.header.auth_fail or ml.header.reply_to_mismatch
            or ml.header.display_name_spoof or bool(ml.header.lookalike_domain) or ml.url_heuristic_hits >= 2
            or "dangerous attachment" in ml.content_lures or len(ml.content_lures) >= 2)
