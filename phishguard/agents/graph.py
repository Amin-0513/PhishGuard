"""Multi-agent investigation (LangGraph).

plan (supervisor) -> [email_analysis | url_domain | threat_intel] in parallel
  -> evidence_verifier (supervisor, reflect loop) -> risk_assessment -> reporting (supervisor)

Every agent gathers tool evidence deterministically, then (if a Groq key is set) asks the LLM to
interpret it. Without a key or on LLM failure each agent falls back to rule-based output, so the
pipeline always produces a verdict.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import operator
import re
import time
from functools import lru_cache
from typing import Annotated, Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field

from .. import risk as risk_mod
from .. import store
from ..config import load
from ..features.links import is_strong, registered_domain
from ..log import get_logger
from ..ml import models
from ..schemas import AgentFinding, Evidence, FinalVerdict, MLResult, ParsedEmail
from ..tools import fetch_page, safe_browsing, whois_tool
from . import llm

log = get_logger("agents")
WORKERS = ("email_analysis", "url_domain", "threat_intel")
_NO_FETCH = re.compile(r"unsub|opt[-_]?out|preferences|manage[-_]?subscription|email[-_]?settings|"
                       r"verify[-_]?email|login[_-]?token|loginT=|magic[-_]?link", re.I)
Label = Literal["Legitimate", "Suspicious", "Phishing", "Malicious"]


def _merge(a: dict, b: dict) -> dict:
    return {**(a or {}), **(b or {})}


class State(TypedDict, total=False):
    message_id: str
    email: dict
    ml: dict
    findings: Annotated[list, operator.add]
    tools: Annotated[dict, _merge]
    verifier: dict
    risk: dict
    verdict: dict
    agents_used: Annotated[list, operator.add]


# ----------------------------------------------------------------------------- LLM output schemas
class AgentOut(BaseModel):
    summary: str = Field(description="2-4 sentence assessment")
    verdict_hint: Label
    confidence: float = Field(ge=0, le=1)
    key_points: list[str] = Field(default_factory=list, description="up to 6 concrete evidence points")


class VerifierOut(BaseModel):
    consistent: bool = Field(description="do the agent findings agree with the raw evidence?")
    notes: str = Field(description="what was confirmed, what was rejected and why")
    rejected_claims: list[str] = Field(default_factory=list)
    risk_adjust: int = Field(ge=-15, le=15, description="adjustment to the rule-based risk score")
    recheck_urls: list[str] = Field(default_factory=list, description="unchecked URLs that still need page analysis")


class ReportOut(BaseModel):
    explanation: str = Field(description="plain-language explanation for a non-technical user, 3-6 sentences")
    recommended_actions: list[str] = Field(description="3-6 short, concrete actions")


# ----------------------------------------------------------------------------- helpers
def _ev(state: State, stage: str, payload=None) -> None:
    store.add_event(state["message_id"], stage, payload)


def _ml(state: State) -> MLResult:
    return MLResult.model_validate(state["ml"])


def _email(state: State) -> ParsedEmail:
    return ParsedEmail.model_validate(state["email"])


def _finding(agent: str, out: AgentOut | None, fallback: AgentFinding, ev_type: str) -> AgentFinding:
    if out is None:
        return fallback
    ev = [Evidence(type=ev_type, source=agent, detail=p, weight="medium") for p in out.key_points[:6]]
    return AgentFinding(agent=agent, summary=out.summary, verdict_hint=out.verdict_hint,
                        confidence=out.confidence, evidence=ev or fallback.evidence)


def _hint(p: float) -> str:
    return "Phishing" if p >= 0.7 else "Suspicious" if p >= 0.3 else "Legitimate"


# ----------------------------------------------------------------------------- nodes
def plan(state: State) -> dict:
    ml = _ml(state)
    enabled = load()["agents"]["enabled"]
    _ev(state, "plan", {"workers": [w for w in WORKERS if w in enabled],
                        "reason": f"spam={ml.spam_prob:.2f}, max_url_phish={ml.max_phish_prob:.2f}, "
                                  f"links={len(ml.links)}, header_flags={len(ml.header.flags)}"})
    return {"agents_used": ["supervisor"]}


def email_analysis(state: State) -> dict:
    e, ml = _email(state), _ml(state)
    _ev(state, "email_analysis:start")
    att = ", ".join(f"{a.filename} ({a.content_type})" for a in e.attachments) or "none"
    user = (f"Analyse this email for phishing / social engineering (urgency, threats, credential or payment requests, "
            f"impersonation, mismatched sender).\n<data>\nFrom: {e.sender}\nReply-To: {e.reply_to or '-'}\n"
            f"Return-Path: {e.return_path or '-'}\nSPF={ml.header.spf} DKIM={ml.header.dkim} DMARC={ml.header.dmarc}\n"
            f"Header flags: {ml.header.flags or 'none'}\nAttachments: {att}\n"
            f"Spam model probability: {ml.spam_prob:.2f} (marketing newsletters often score high; spam is not "
            f"phishing)\nSender verified by Gmail (SPF/DKIM/DMARC pass, own domain, no spoofing): "
            f"{ml.sender_authenticated}\nSocial-engineering patterns found by rules: {ml.content_lures or 'none'}\n"
            f"Links (incl. defanged): {[lk.url[:80] for lk in ml.links[:5]] or 'none'}\n"
            f"</data>\n"
            f"<email>\nSubject: {e.subject}\n\n{llm.prepare_text(e.text)}\n</email>")
    out = llm.structured(AgentOut, "You are the Email Analysis agent.", user)
    ev = [Evidence(type="ml", source="spam_model", detail=f"spam probability {ml.spam_prob:.2f}",
                   weight="high" if ml.spam_prob >= 0.7 else "low")]
    ev += [Evidence(type="header", source="header_analysis", detail=f, weight="medium") for f in ml.header.flags]
    fb = AgentFinding(agent="email_analysis", summary=f"Spam model {ml.spam_prob:.2f}; {len(ml.header.flags)} header flag(s).",
                      verdict_hint=_hint(max(ml.spam_prob, 0.5 if ml.header.flags else 0)),  # type: ignore[arg-type]
                      confidence=0.6, evidence=ev)
    f = _finding("email_analysis", out, fb, "content")
    _ev(state, "email_analysis:done", {"summary": f.summary, "hint": f.verdict_hint, "llm": out is not None})
    return {"findings": [f.model_dump()], "agents_used": ["email_analysis"]}


def _page_facts(link_url: str, page: dict) -> dict:
    html = page.get("html") or ""
    title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    final_reg = registered_domain(re.sub(r"^https?://([^/:]+).*", r"\1", page.get("final_url") or ""))
    return {"status": page.get("status"), "final_url": page.get("final_url"), "redirects": page.get("redirects", []),
            "error": page.get("error"), "title": (title.group(1).strip()[:120] if title else ""),
            "password_field": bool(re.search(r"type\s*=\s*[\"']?password", html, re.I)),
            "form": bool(re.search(r"<form\b", html, re.I)),
            "cross_domain_redirect": bool(final_reg and final_reg != registered_domain(
                re.sub(r"^https?://([^/:]+).*", r"\1", link_url)))}


def check_pages(urls: list[str]) -> tuple[dict, dict]:
    """Fetch pages, rescore with page HTML. Returns (page_facts, link_probs)."""
    pages, probs = {}, {}
    if not urls:
        return pages, probs
    with cf.ThreadPoolExecutor(min(5, len(urls))) as ex:
        fetched = dict(zip(urls, ex.map(fetch_page.fetch, urls)))
    scored = [(u, p) for u, p in fetched.items() if p.get("html")]
    for (u, p), prob in zip(scored, models.phish_probs([(p["final_url"] or u, p["html"]) for u, p in scored])):
        probs[u] = round(prob, 4)
    for u, p in fetched.items():
        pages[u] = {**_page_facts(u, p), "phish_prob_with_page": probs.get(u)}
    return pages, probs


def url_domain(state: State) -> dict:
    ml = _ml(state)
    _ev(state, "url_domain:start", {"links": len(ml.links)})
    ok = ml.sender_authenticated
    links = sorted(ml.links, key=lambda lk: risk_mod.link_score(lk, {}, ok), reverse=True)
    domains = list(dict.fromkeys(lk.registered_domain for lk in links if lk.registered_domain))[:8]
    sender_dom = registered_domain(_email(state).sender_domain)
    if sender_dom and sender_dom not in domains:
        domains.append(sender_dom)
    with cf.ThreadPoolExecutor(4) as ex:
        whois = dict(zip(domains, ex.map(whois_tool.lookup, domains)))
    _ev(state, "tool:whois", {d: {"age_days": w.get("age_days"), "registrar": w.get("registrar"), "error": w.get("error")}
                              for d, w in whois.items()})
    # Opening a link = clicking it. Never open a verified sender's own tracking links (could log in / confirm
    # actions) or any unsubscribe link; only third-party / unverified links worth checking.
    to_fetch = [lk.url for lk in links
                if not (lk.first_party and ok) and not _NO_FETCH.search(lk.url) and lk.source != "defanged"
                and risk_mod.link_score(lk, {}, ok) >= 0.2][:5]
    pages, probs = check_pages(to_fetch)
    _ev(state, "tool:fetch_page", {u: {k: v for k, v in p.items() if k != "redirects"} for u, p in pages.items()}
        or {"skipped": {"reason": "no third-party or suspicious links worth opening"}})
    tl = {"link_probs": probs, "pages": pages, "whois": whois}  # what risk.link_score needs

    new_days = load()["risk"]["new_domain_days"]
    ev: list[Evidence] = []
    for d, w in whois.items():
        if w.get("age_days") is not None and w["age_days"] < new_days:
            ev.append(Evidence(type="whois", source="whois", detail=f"{d} registered only {w['age_days']} days ago", weight="high"))
    for lk in links:
        p = risk_mod.link_score(lk, tl, ok)
        if p >= 0.5:
            ev.append(Evidence(type="ml", source="phish_link_model", detail=f"{lk.url[:100]} phishing probability {p:.2f}",
                               weight="high" if p >= 0.8 else "medium"))
        if not (lk.first_party and ok):
            for h in [h for h in lk.heuristics if is_strong(h)][:3]:
                ev.append(Evidence(type="url", source="url_heuristics", detail=f"{lk.domain}: {h}", weight="medium"))
    if ok:
        ev.append(Evidence(type="header", source="header_analysis", weight="low",
                           detail=f"sender {sender_dom} verified by Gmail (SPF/DKIM/DMARC pass); "
                                  f"{sum(lk.first_party for lk in links)} of {len(links)} links on its own domain"))
    for u, pf in pages.items():
        if pf["password_field"]:
            ev.append(Evidence(type="page", source="fetch_page", detail=f"{u[:80]} serves a password form", weight="high"))
        if pf["cross_domain_redirect"]:
            ev.append(Evidence(type="page", source="fetch_page", detail=f"{u[:80]} redirects to {pf['final_url'][:80]}", weight="medium"))

    facts = {"sender_domain": sender_dom, "sender_verified_by_gmail": ok,
             "links": [{"url": lk.url[:200], "shown_text": lk.display_text[:80], "first_party": lk.first_party,
                        "url_only_model_score": lk.phish_prob, "page_model_score": probs.get(lk.url),
                        "adjusted_score": round(risk_mod.link_score(lk, tl, ok), 3),
                        "red_flags": [h for h in lk.heuristics if is_strong(h)]} for lk in links[:10]],
             "whois": {d: {k: w.get(k) for k in ("age_days", "registrar", "country", "error")} for d, w in whois.items()},
             "pages": pages}
    out = llm.structured(AgentOut, "You are the URL & Domain Intelligence agent. Assess whether the links/domains are "
                         "malicious. Important: url_only_model_score over-flags long tracking/marketing links; trust "
                         "page_model_score and adjusted_score more. Links on a Gmail-verified sender's own domain "
                         "(first_party=true) are normally legitimate. Base the verdict on real red flags: look-alike "
                         "domains, new domains, password forms on third-party pages, cross-domain redirects, "
                         "Safe Browsing hits.", f"<data>\n{json.dumps(facts, default=str)[:7000]}\n</data>")
    top = max((risk_mod.link_score(lk, tl, ok) for lk in links), default=0.0)
    fb = AgentFinding(agent="url_domain", summary=f"{len(links)} link(s); highest phishing probability {top:.2f}; "
                      f"{sum(1 for e in ev if e.type == 'whois')} newly-registered domain(s).",
                      verdict_hint=_hint(top), confidence=0.7, evidence=ev[:12])  # type: ignore[arg-type]
    f = _finding("url_domain", out, fb, "url")
    if out is not None:
        f.evidence = (ev + f.evidence)[:14]
    _ev(state, "url_domain:done", {"summary": f.summary, "hint": f.verdict_hint, "llm": out is not None})
    return {"findings": [f.model_dump()], "tools": {"whois": whois, "pages": pages, "link_probs": probs},
            "agents_used": ["url_domain"]}


def threat_intel(state: State) -> dict:
    ml = _ml(state)
    _ev(state, "threat_intel:start")
    res = safe_browsing.check([lk.url for lk in ml.links])
    _ev(state, "tool:safe_browsing", res)
    ev = [Evidence(type="threat_intel", source="google_safe_browsing", detail=f"{u[:100]} listed as {', '.join(t)}",
                   weight="high") for u, t in res["matches"].items()]
    if res["checked"]:
        summary = f"{len(res['matches'])} of {len(ml.links)} link(s) on Google Safe Browsing blocklists."
    else:
        summary = f"Threat-intel lookup skipped ({res['error']})."
    f = AgentFinding(agent="threat_intel", summary=summary, verdict_hint="Malicious" if res["matches"] else "Legitimate",
                     confidence=0.95 if res["matches"] else (0.5 if res["checked"] else 0.1), evidence=ev)
    _ev(state, "threat_intel:done", {"summary": summary})
    return {"findings": [f.model_dump()], "tools": {"safe_browsing": res}, "agents_used": ["threat_intel"]}


def evidence_verifier(state: State) -> dict:
    ml = _ml(state)
    tools = dict(state.get("tools") or {})
    max_iter = int(load()["llm"].get("max_iterations", 2))
    out: VerifierOut | None = None
    for it in range(1, max_iter + 1):
        prelim = risk_mod.compute(ml, tools)
        payload = {"findings": [{k: f[k] for k in ("agent", "summary", "verdict_hint", "confidence")} | {
                       "evidence": [e["detail"] for e in f["evidence"]][:8]} for f in state.get("findings", [])],
                   "raw": {"spam_prob": ml.spam_prob, "max_adjusted_link_score": ml.max_phish_prob,
                           "sender_verified_by_gmail": ml.sender_authenticated,
                           "link_probs_with_page": tools.get("link_probs"), "header": ml.header.model_dump(),
                           "checked_pages": list((tools.get("pages") or {}).keys()),
                           "all_links": [lk.url[:150] for lk in ml.links],
                           "safe_browsing": (tools.get("safe_browsing") or {}).get("matches")},
                   "rule_based_score": prelim.score}
        out = llm.structured(VerifierOut, "You are the Evidence Verifier (supervisor). Cross-check each agent's claims "
                             "against the raw evidence, reject unsupported claims, and suggest a bounded adjustment "
                             "(-15..15) to the rule-based score. List recheck_urls only for suspicious links whose page "
                             "was not yet checked.", f"<data>\n{json.dumps(payload, default=str)[:8000]}\n</data>",
                             kind="supervisor")
        if out is None:
            break
        todo = [u for u in out.recheck_urls if u in {lk.url for lk in ml.links}
                and u not in (tools.get("pages") or {})][:3]
        _ev(state, "evidence_verifier:iteration", {"iteration": it, "consistent": out.consistent,
                                                    "risk_adjust": out.risk_adjust, "recheck": todo})
        if not todo or it == max_iter:
            break
        pages, probs = check_pages(todo)
        tools["pages"] = {**(tools.get("pages") or {}), **pages}
        tools["link_probs"] = {**(tools.get("link_probs") or {}), **probs}
    v = out.model_dump() if out else {"consistent": True, "notes": "LLM verifier unavailable; rule-based evidence used as-is.",
                                      "rejected_claims": [], "risk_adjust": 0, "recheck_urls": []}
    _ev(state, "evidence_verifier:done", {"notes": v["notes"][:300], "risk_adjust": v["risk_adjust"]})
    return {"verifier": v, "tools": tools, "agents_used": ["evidence_verifier"]}


def risk_assessment(state: State) -> dict:
    ml = _ml(state)
    ea = next((f for f in state.get("findings", []) if f["agent"] == "email_analysis"
               and any(e["type"] == "content" for e in f["evidence"])), None)  # only a real LLM reading counts
    tools = {**(state.get("tools") or {}), "content_verdict": (ea["verdict_hint"], ea["confidence"]) if ea else None}
    r = risk_mod.compute(ml, tools, (state.get("verifier") or {}).get("risk_adjust", 0))
    _ev(state, "risk_assessment", r.model_dump())
    return {"risk": r.model_dump(), "agents_used": ["risk_assessment"]}


def build_verdict(ml: MLResult, risk: dict, findings: list[dict], tools: dict, explanation: str | None,
                  actions: list[str] | None, agents_used: list[str], deep: bool) -> FinalVerdict:
    cfg = load()
    probs = (tools or {}).get("link_probs") or {}
    sb = ((tools or {}).get("safe_browsing") or {}).get("matches") or {}
    bad = [lk.url for lk in ml.links
           if risk_mod.link_score(lk, tools, ml.sender_authenticated) >= cfg["thresholds"]["phish_url"] or lk.url in sb]
    evidence: list[Evidence] = []
    seen = set()
    for f in findings:
        for e in f.get("evidence", []):
            if e["detail"] not in seen:
                seen.add(e["detail"])
                evidence.append(Evidence.model_validate(e))
    if not findings:
        evidence.append(Evidence(type="ml", source="spam_model", detail=f"spam probability {ml.spam_prob:.2f}", weight="low"))
        if ml.links:
            evidence.append(Evidence(type="ml", source="phish_link_model",
                                     detail=f"highest link phishing probability {ml.max_phish_prob:.2f}", weight="low"))
        evidence += [Evidence(type="header", source="header_analysis", detail=f) for f in ml.header.flags]
    for lure in ml.content_lures:
        d = f"message uses {lure} language"
        if d not in seen:
            seen.add(d)
            evidence.append(Evidence(type="content", source="content_rules", detail=d, weight="medium"))
    order = {"high": 0, "medium": 1, "low": 2}
    evidence.sort(key=lambda e: order[e.weight])
    label = risk["label"]
    if explanation is None:
        top = "; ".join(e.detail for e in evidence[:4]) or "no risk indicators found"
        explanation = (f"Risk score {risk['score']}/100 ({label}). Key signals: {top}."
                       + ("" if deep else " Stage-1 models found nothing suspicious, so no deep investigation was run."))
    if not actions:
        actions = {"Legitimate": ["No action needed.", "Stay alert for unexpected requests for credentials or payment."],
                   "Suspicious": ["Do not click links or open attachments until verified.",
                                  "Verify the request with the sender through a known, separate channel.",
                                  "Report the email to your IT/security team."],
                   }.get(label, ["Do not click any links or open attachments.", "Do not reply or enter any credentials.",
                                 "Report the email as phishing and delete it.",
                                 "If you already clicked or entered data, change your password and enable 2FA immediately."])
    score = int(risk["score"])
    return FinalVerdict(classification=label, confidence=round(min(0.99, 0.5 + abs(score - 50) / 100), 2), risk_score=score,
                        severity=risk["severity"], evidence=evidence[:20], malicious_links=bad, explanation=explanation,
                        recommended_actions=actions, agents_used=agents_used, deep_analysis=deep)


def reporting(state: State) -> dict:
    ml, r, e = _ml(state), state["risk"], _email(state)
    payload = {"subject": e.subject[:200], "sender": e.sender[:200], "risk": r,
               "findings": [{k: f[k] for k in ("agent", "summary", "verdict_hint")} for f in state.get("findings", [])],
               "verifier_notes": (state.get("verifier") or {}).get("notes", "")}
    out = llm.structured(ReportOut, f"You are the Reporting agent. The final classification is fixed as '{r['label']}' "
                         f"(risk {r['score']}/100, severity {r['severity']}); explain it, do not change it.",
                         f"<data>\n{json.dumps(payload, default=str)[:6000]}\n</data>", kind="supervisor")
    v = build_verdict(ml, r, state.get("findings", []), state.get("tools") or {},
                      out.explanation if out else None, out.recommended_actions if out else None,
                      list(dict.fromkeys([*state.get("agents_used", []), "reporting"])), True)
    _ev(state, "reporting:done", {"classification": v.classification, "risk": v.risk_score, "llm": out is not None})
    return {"verdict": v.model_dump(), "agents_used": ["reporting"]}


@lru_cache(maxsize=1)
def graph():
    enabled = set(load()["agents"]["enabled"])
    g = StateGraph(State)
    g.add_node("plan", plan)
    workers = [w for w in WORKERS if w in enabled]
    fns = {"email_analysis": email_analysis, "url_domain": url_domain, "threat_intel": threat_intel}
    for w in workers:
        g.add_node(w, fns[w])
    g.add_node("evidence_verifier", evidence_verifier)
    g.add_node("risk_assessment", risk_assessment)
    g.add_node("reporting", reporting)
    g.add_edge(START, "plan")
    for w in workers:
        g.add_edge("plan", w)
    g.add_edge(workers or ["plan"], "evidence_verifier")
    g.add_edge("evidence_verifier", "risk_assessment")
    g.add_edge("risk_assessment", "reporting")
    g.add_edge("reporting", END)
    return g.compile()


def investigate(email: ParsedEmail, ml: MLResult) -> FinalVerdict:
    t0 = time.perf_counter()
    out = graph().invoke({"message_id": email.message_id, "email": email.model_dump(), "ml": ml.model_dump(),
                          "findings": [], "tools": {}, "agents_used": []})
    v = FinalVerdict.model_validate(out["verdict"])
    v.timings_ms["investigation_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return v
