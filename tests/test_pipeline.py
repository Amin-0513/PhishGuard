"""Offline tests (no Gmail / Groq / network needed)."""
from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("GROQ_API_KEY", "")  # force deterministic agent fallback

from phishguard import risk, stage1
from phishguard.features import headers
from phishguard.features.links import extract_links, heuristics, unwrap
from phishguard.ingest.parser import from_text, parse_bytes
from phishguard.ml import models

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def load(name):
    return parse_bytes((SAMPLES / name).read_bytes(), source="sample")


def test_parser_reads_headers_and_html_text():
    e = load("phishing_paypal.eml")
    assert e.sender_domain == "paypa1-account-verify.xyz"
    assert "temporarily limited" in e.text
    assert "spf=fail" in e.auth_results


def test_link_extraction_and_mismatch_heuristic():
    links = extract_links(load("phishing_paypal.eml"))
    assert links and links[0].domain == "paypa1-account-verify.xyz"
    assert any("link text shows" in h for h in links[0].heuristics)


def test_safelinks_unwrap():
    target, orig = unwrap("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.top%2Flogin&data=x")
    assert target == "https://evil.top/login" and orig


def test_short_brand_not_false_positive():
    assert not any("brand" in h for h in heuristics("https://groups.google.com/forum"))


def test_header_flags():
    hf = headers.analyse(load("phishing_paypal.eml"))
    assert hf.spf == "fail" and hf.dmarc == "fail" and hf.auth_fail
    assert hf.reply_to_mismatch and hf.lookalike_domain == "paypal"
    assert not headers.analyse(load("legitimate_meeting.eml")).flags


def test_spam_model():
    assert models.spam_prob("CONGRATULATIONS you won $1,000,000 claim your prize now send bank details") > 0.5
    assert models.spam_prob("Hi team, the meeting is moved to Thursday 3pm, bring your slides") < 0.5


def test_stage1_and_risk_end_to_end():
    phish = stage1.run(load("phishing_paypal.eml"))
    legit = stage1.run(load("legitimate_meeting.eml"))
    assert phish.max_phish_prob > 0.5
    assert stage1.needs_investigation(phish)
    r_phish, r_legit = risk.compute(phish), risk.compute(legit)
    assert r_phish.score > r_legit.score
    assert r_phish.label in ("Phishing", "Malicious")
    assert r_legit.label == "Legitimate"


def test_verified_newsletter_with_tracking_links_is_legitimate():
    """Real-world false positive: DMARC-pass sender + long first-party click-tracking links scored 0.99 URL-only."""
    raw = (b"From: Discord <noreply@discord.com>\r\nTo: me@example.com\r\nSubject: vicdevman_ mentioned you\r\n"
           b"Message-ID: <t1@discord.com>\r\nAuthentication-Results: mx.google.com; dkim=pass header.i=@discord.com; "
           b"spf=pass smtp.mailfrom=discord.com; dmarc=pass header.from=discord.com\r\nContent-Type: text/html\r\n\r\n"
           b"<a href='https://click.discord.com/ls/click?upn=u001.a0NJ38DJJG1sulNx5wS1jvdSQ2XvqHIrLV9yv-2FClqGMs"
           b"aZ9-2FkLmQpRtYvXwN3bC8dE5fG7hJ1kL2mN4pQ6rS8tU0vW'>View message</a>")
    ml = stage1.run(parse_bytes(raw))
    assert ml.sender_authenticated and ml.links[0].first_party
    assert ml.max_phish_prob < 0.3
    assert risk.compute(ml).label == "Legitimate"


def test_freemail_bank_lure_with_defanged_link_is_flagged():
    """Real-world miss: org-named sender on a personal gmail.com account, urgency + threat + credential request,
    link written defanged. Gmail DMARC pass must NOT make it trusted."""
    raw = (b"From: Secure eHealth Cloud System <someone@gmail.com>\r\nTo: me@example.com\r\nSubject: project submision"
           b"\r\nMessage-ID: <t2@gmail.com>\r\nAuthentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; "
           b"spf=pass; dmarc=pass header.from=gmail.com\r\nContent-Type: text/plain\r\n\r\n"
           b"Dear Customer, your AcmeBank account has been temporarily suspended due to unusual activity. Verify your "
           b"identity within 24 hours to avoid permanent closure: hxxp://acmebank-secure-verify[.]test/login")
    ml = stage1.run(parse_bytes(raw))
    assert not ml.sender_authenticated                       # free-mail is never "verified"
    assert ml.header.display_name_spoof                      # org name on a personal account
    assert any(lk.source == "defanged" for lk in ml.links)   # defanged link is analysed
    assert len(ml.content_lures) >= 3
    assert stage1.needs_investigation(ml)
    assert risk.compute(ml).label in ("Suspicious", "Phishing", "Malicious")


def test_short_harmless_personal_email_is_legitimate():
    """Real-world false positive: 'hi how are you?' from a personal Gmail account with an odd display name scored
    Suspicious (spam model 0.95 on 4 words + display-name flag). No link/attachment/request -> cannot phish."""
    raw = (b"From: Secure eHealth Cloud System <someone@gmail.com>\r\nTo: me@example.com\r\nSubject: leave request"
           b"\r\nMessage-ID: <t3@gmail.com>\r\nAuthentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass"
           b"\r\nContent-Type: text/plain\r\n\r\nhi how are you?")
    ml = stage1.run(parse_bytes(raw))
    assert not ml.has_payload
    assert not stage1.needs_investigation(ml)
    r = risk.compute(ml, {"content_verdict": ("Suspicious", 0.8)}, llm_adjust=15)  # even if the AI is wary
    assert r.label == "Legitimate"


def test_manual_text_html_detection():
    e = from_text("hi", "<p>Click <a href='http://x.top/login'>here</a></p>")
    assert e.html and "Click" in e.text
