"""Deterministic, explainable risk score (0-100) from ML outputs + tool evidence (+ bounded LLM adjust)."""
from __future__ import annotations

from .config import load
from .features.links import is_strong
from .schemas import MLResult, RiskBreakdown


def label_for(score: int) -> str:
    lab = load()["risk"]["labels"]
    if score >= lab["malicious"]:
        return "Malicious"
    if score >= lab["phishing"]:
        return "Phishing"
    if score >= lab["suspicious"]:
        return "Suspicious"
    return "Legitimate"


def severity_for(score: int) -> str:
    sev = load()["risk"]["severity"]
    if score >= sev["high"]:
        return "Critical"
    if score >= sev["medium"]:
        return "High"
    if score >= sev["low"]:
        return "Medium"
    return "Low"


_SOFT_FOR_VERIFIED = ("URL shortener", "link text shows")


def link_score(lk, tools: dict | None, sender_ok: bool) -> float:
    """Best estimate of one link's phishing risk.

    The DistilBERT model over-flags long tracking URLs (URL-only) and script-heavy sites with little visible text
    (page-based, e.g. x.com / discord.com). So a model score counts in full only when a real red flag backs it up:
    a strong URL flag, a password form on the page, or a newly registered domain. Otherwise it is discounted.
    """
    tools = tools or {}
    page = (tools.get("link_probs") or {}).get(lk.url)
    if page is None and not tools.get("pages") and not tools.get("whois"):
        return lk.effective_prob if lk.effective_prob is not None else (lk.phish_prob or 0.0)  # stage-1 value
    p = page if page is not None else (lk.phish_prob or 0.0)
    red = [h for h in lk.heuristics if is_strong(h) and not (sender_ok and h.startswith(_SOFT_FOR_VERIFIED))]
    if ((tools.get("pages") or {}).get(lk.url) or {}).get("password_field"):
        red.append("password form")
    age = ((tools.get("whois") or {}).get(lk.registered_domain) or {}).get("age_days")
    if age is not None and age < load()["risk"]["new_domain_days"]:
        red.append("new domain")
    if lk.first_party and sender_ok:
        return round(p * (0.5 if red else 0.1), 4)
    if red:
        return round(p, 4)
    factor = 0.5 if sender_ok else 0.8
    if age is not None and age > 365:  # long-established domain, no red flags
        factor *= 0.6
    return round(p * factor, 4)


def compute(ml: MLResult, tools: dict | None = None, llm_adjust: int = 0) -> RiskBreakdown:
    cfg = load()["risk"]
    w = cfg["weights"]
    tools = tools or {}
    rules: list[str] = []

    max_phish = max((link_score(lk, tools, ml.sender_authenticated) for lk in ml.links), default=0.0)
    whois = tools.get("whois") or {}
    young = [d for d, r in whois.items() if r.get("age_days") is not None and r["age_days"] < cfg["new_domain_days"]]
    sb_hits = (tools.get("safe_browsing") or {}).get("matches") or {}

    comp = {
        "spam": w["spam"] * ml.spam_signal,
        "max_url_phish": w["max_url_phish"] * max_phish,
        "safe_browsing_hit": w["safe_browsing_hit"] if sb_hits else 0.0,
        "new_domain": w["new_domain"] if young else 0.0,
        "header_auth_fail": w["header_auth_fail"] if ml.header.auth_fail else 0.0,
        "reply_to_mismatch": w["reply_to_mismatch"] if ml.header.reply_to_mismatch else 0.0,
        "url_heuristics": w["url_heuristics"] * min(ml.url_heuristic_hits / 2, 1.0),
    }
    if ml.content_lures:  # urgency, threats, credential/payment requests, prize bait, "Dear customer"
        comp["content_lures"] = w.get("content_lures", 15) * min(len(ml.content_lures) / 3, 1.0)
    hint, conf = tools.get("content_verdict") or (None, 0.0)  # Email-analysis agent's reading of the message
    if hint in ("Phishing", "Malicious"):
        comp["ai_content_verdict"] = w.get("ai_content_verdict", 20) * conf
    elif hint == "Suspicious":
        comp["ai_content_verdict"] = w.get("ai_content_verdict", 20) * 0.4 * conf
    if ml.sender_authenticated and not sb_hits:  # Gmail verified the sender domain (DMARC/SPF+DKIM pass)
        comp["verified_sender"] = float(w.get("verified_sender", -10))
    if ml.header.display_name_spoof or ml.header.lookalike_domain:
        comp["sender_spoofing"] = w["reply_to_mismatch"] * 2
    base = max(0.0, sum(comp.values()))

    floor = 0
    if sb_hits:
        floor = max(floor, cfg["labels"]["malicious"])
        rules.append("Google Safe Browsing match -> at least Malicious")
    if max_phish >= 0.9 and (young or ml.header.auth_fail or ml.header.lookalike_domain):
        floor = max(floor, cfg["labels"]["phishing"])
        rules.append("high-confidence phishing URL + corroborating signal -> at least Phishing")
    if max_phish >= 0.97 and not ml.sender_authenticated:
        floor = max(floor, cfg["labels"]["phishing"])
        rules.append("phishing-link model >= 0.97 (unverified sender) -> at least Phishing")

    cap = int(w["llm_adjust_max"])
    llm_adjust = max(-cap, min(cap, int(llm_adjust)))
    score = int(round(max(0, min(100, max(base, floor) + llm_adjust))))
    if score < floor:
        score = floor  # the LLM adjustment may not push the score below a hard rule's floor
    no_payload_cap = cfg["labels"]["suspicious"] - 5
    if not ml.has_payload and not ml.header.auth_fail and not sb_hits and score > no_payload_cap:
        score = no_payload_cap
        rules.append("no link, attachment or request in the message -> cannot phish; capped at Legitimate")
    return RiskBreakdown(score=score, base_score=round(base, 2), llm_adjust=llm_adjust,
                         components={k: round(v, 2) for k, v in comp.items()}, rules_applied=rules,
                         label=label_for(score), severity=severity_for(score))  # type: ignore[arg-type]
