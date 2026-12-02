"""MIME email -> ParsedEmail (headers, bodies, attachment metadata). Never executes content."""
from __future__ import annotations

import email
import hashlib
import html as html_lib
import re
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr

from ..schemas import Attachment, ParsedEmail

_TAG_RE = re.compile(r"<[^>]+>")
_BLOCK_RE = re.compile(r"<(script|style|head)\b[^>]*>.*?</\1\s*>", re.S | re.I)
_BR_RE = re.compile(r"<(br|/p|/div|/tr|/li|/h\d)\b[^>]*>", re.I)
_WS_RE = re.compile(r"[ \t\r\f\v]+")
KEEP_HEADERS = ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID",
                "Authentication-Results", "Received-SPF", "DKIM-Signature", "X-Mailer", "List-Unsubscribe",
                "X-Originating-IP", "Content-Type")


def html_to_text(html: str) -> str:
    t = _BLOCK_RE.sub(" ", html or "")
    t = _BR_RE.sub("\n", t)
    t = html_lib.unescape(_TAG_RE.sub(" ", t))
    lines = [_WS_RE.sub(" ", ln).strip() for ln in t.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _decode(part) -> str:
    try:
        return part.get_content()
    except Exception:  # noqa: BLE001 - malformed charsets are common in spam
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")


def parse_bytes(raw: bytes, source: str = "imap") -> ParsedEmail:
    msg: EmailMessage = email.message_from_bytes(raw, policy=policy.default)  # type: ignore[assignment]
    text_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        if disp == "attachment" or part.get_filename():
            payload = part.get_payload(decode=True) or b""
            attachments.append(Attachment(filename=part.get_filename() or "", content_type=ctype, size=len(payload)))
        elif ctype == "text/plain":
            text_parts.append(_decode(part))
        elif ctype == "text/html":
            html_parts.append(_decode(part))

    html = "\n".join(html_parts)
    text = "\n".join(text_parts).strip() or html_to_text(html)
    sender = str(msg.get("From", ""))
    sender_addr = parseaddr(sender)[1].lower()
    mid = str(msg.get("Message-ID", "")).strip() or "<generated-" + hashlib.sha1(raw[:4000]).hexdigest()[:16] + ">"
    headers = {h: str(msg.get(h)) for h in KEEP_HEADERS if msg.get(h) is not None}
    return ParsedEmail(
        message_id=mid,
        subject=str(msg.get("Subject", "")),
        sender=sender,
        sender_address=sender_addr,
        sender_domain=_domain(sender_addr),
        reply_to=", ".join(a for _, a in getaddresses([str(msg.get("Reply-To", ""))]) if a),
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        to=str(msg.get("To", "")),
        date=str(msg.get("Date", "")),
        text=text[:200_000],
        html=html[:500_000],
        headers=headers,
        auth_results=" ".join(str(v) for v in (msg.get_all("Authentication-Results") or [])),
        received_count=len(msg.get_all("Received") or []),
        attachments=attachments,
        source=source,
    )


def from_text(subject: str, body: str, sender: str = "unknown@manual.local") -> ParsedEmail:
    """Build a ParsedEmail from pasted text (manual analysis tab)."""
    is_html = bool(re.search(r"<(html|body|a|div|p)\b", body, re.I))
    mid = "<manual-" + hashlib.sha1((subject + body).encode()).hexdigest()[:16] + ">"
    addr = parseaddr(sender)[1].lower()
    return ParsedEmail(message_id=mid, subject=subject, sender=sender, sender_address=addr, sender_domain=_domain(addr),
                       text=html_to_text(body) if is_html else body, html=body if is_html else "", source="manual")
