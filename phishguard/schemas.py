"""Typed data contracts shared by the pipeline, agents, storage and UI."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Label = Literal["Legitimate", "Suspicious", "Phishing", "Malicious"]
Severity = Literal["Low", "Medium", "High", "Critical"]


class Attachment(BaseModel):
    filename: str = ""
    content_type: str = ""
    size: int = 0


class ParsedEmail(BaseModel):
    message_id: str
    subject: str = ""
    sender: str = ""             # full From header
    sender_address: str = ""
    sender_domain: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    date: str = ""
    text: str = ""               # plain-text body (from text/plain or stripped HTML)
    html: str = ""               # raw HTML body (never rendered in UI)
    headers: dict[str, str] = Field(default_factory=dict)
    auth_results: str = ""
    received_count: int = 0
    attachments: list[Attachment] = Field(default_factory=list)
    source: str = "imap"         # imap | manual | sample


class LinkInfo(BaseModel):
    url: str
    display_text: str = ""
    domain: str = ""
    registered_domain: str = ""
    source: str = "text"          # text | href | form
    unwrapped_from: str = ""      # original redirector / safelink URL
    phish_prob: float | None = None       # raw DistilBERT score on the URL alone
    effective_prob: float | None = None   # after trust adjustments (first-party / verified sender / red flags)
    first_party: bool = False             # link is on the sender's own domain (or a known alias)
    heuristics: list[str] = Field(default_factory=list)


class HeaderFlags(BaseModel):
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    display_name_spoof: bool = False
    lookalike_domain: str = ""
    flags: list[str] = Field(default_factory=list)

    @property
    def auth_fail(self) -> bool:
        return any(v in ("fail", "softfail", "permerror") for v in (self.spf, self.dkim, self.dmarc))


class MLResult(BaseModel):
    spam_prob: float
    spam_label: Literal["Spam", "Ham"]
    links: list[LinkInfo] = Field(default_factory=list)
    max_phish_prob: float = 0.0
    header: HeaderFlags = Field(default_factory=HeaderFlags)
    url_heuristic_hits: int = 0
    sender_authenticated: bool = False    # DMARC pass (or SPF+DKIM pass), not free-mail, no spoofing flags
    content_lures: list[str] = Field(default_factory=list)  # social-engineering language found in the text
    n_attachments: int = 0
    body_words: int = 0                   # spam model is unreliable on very short texts

    @property
    def has_payload(self) -> bool:
        """Something the recipient could act on: a link, an attachment, or a request/lure.
        An email with none of these cannot phish anyone."""
        return bool(self.links or self.n_attachments or self.content_lures)

    @property
    def spam_signal(self) -> float:
        """Spam probability weighted by text length (full weight from ~25 words)."""
        return self.spam_prob * min(1.0, self.body_words / 25) if self.body_words else self.spam_prob
    timings_ms: dict[str, float] = Field(default_factory=dict)


class Evidence(BaseModel):
    type: str                      # e.g. ml, header, whois, page, threat_intel, content
    source: str                    # agent or tool name
    detail: str
    weight: Literal["low", "medium", "high"] = "medium"


class AgentFinding(BaseModel):
    agent: str
    summary: str
    verdict_hint: Label = "Suspicious"
    confidence: float = Field(0.5, ge=0, le=1)
    evidence: list[Evidence] = Field(default_factory=list)


class RiskBreakdown(BaseModel):
    score: int
    base_score: float
    llm_adjust: int = 0
    components: dict[str, float] = Field(default_factory=dict)
    rules_applied: list[str] = Field(default_factory=list)
    label: Label
    severity: Severity


class FinalVerdict(BaseModel):
    classification: Label
    confidence: float = Field(ge=0, le=1)
    risk_score: int = Field(ge=0, le=100)
    severity: Severity
    evidence: list[Evidence] = Field(default_factory=list)
    malicious_links: list[str] = Field(default_factory=list)
    explanation: str
    recommended_actions: list[str] = Field(default_factory=list)
    agents_used: list[str] = Field(default_factory=list)
    deep_analysis: bool = True
    timings_ms: dict[str, float] = Field(default_factory=dict)
