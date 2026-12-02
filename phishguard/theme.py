"""PhishGuard design system: tokens, one CSS block, and reusable Streamlit building blocks.

Colours come from .streamlit/config.toml (theme) - the CSS below only adds what the theme cannot:
severity stripes, the verdict hero, list-item density, focus rings and the new-mail highlight.
All selectors target `.st-key-<key>` classes generated from element keys (stable public API) plus
plain HTML tags - never Streamlit's private class names.
"""
from __future__ import annotations

import hashlib
import time

import streamlit as st

# ---------------------------------------------------------------- tokens
C = {
    "bg": "#0B0F14", "surface": "#121821", "surface2": "#1A2230", "border": "#263040",
    "text": "#E6EAF0", "text2": "#A3ADBB", "muted": "#7E8998", "accent": "#5B9BFF", "primary": "#2F6FE0",
    "safe": "#34C77B", "low": "#4CB8F5", "medium": "#F2B53A", "high": "#FF8A4C", "critical": "#FF5C6C",
}
# label -> (st colour name, Material Symbol, severity token)
LABEL_META = {
    "Legitimate": ("green", "verified_user", "safe"),
    "Suspicious": ("yellow", "help", "medium"),
    "Phishing": ("orange", "phishing", "high"),
    "Malicious": ("red", "dangerous", "critical"),
}
SEVERITY_META = {"Low": ("blue", "low"), "Medium": ("yellow", "medium"), "High": ("orange", "high"),
                 "Critical": ("red", "critical")}
STATUS_META = {"queued": ("gray", "schedule", "Queued"), "stage1": ("blue", "bolt", "Scanning"),
               "investigating": ("blue", "progress_activity", "Investigating"), "error": ("red", "error", "Failed")}

TIP_CONFIDENCE = "How certain the verdict is, based on the distance of the score from the 50-point midline."

CSS = f"""
<style>
/* ---------- focus + base ---------- */
button:focus-visible, [role="tab"]:focus-visible, input:focus-visible, textarea:focus-visible,
summary:focus-visible, a:focus-visible {{ outline: 2px solid {C['accent']} !important; outline-offset: 2px; }}
[role="tab"] p {{ font-weight: 500; }}

/* ---------- section eyebrow ---------- */
[class*="st-key-eyebrow"] p {{ text-transform: uppercase; letter-spacing: .07em; font-size: 11.5px;
  font-weight: 600; color: {C['text2']}; margin: 0; }}

/* ---------- verdict hero ---------- */
[class*="st-key-hero-"] {{ border: 1px solid {C['border']}; border-radius: 12px; padding: 20px 24px;
  background: {C['surface']}; box-shadow: 0 1px 2px rgba(0,0,0,.45), 0 10px 28px rgba(0,0,0,.28); }}
[class*="st-key-hero-critical"] {{ border-left: 6px solid {C['critical']};
  background: linear-gradient(100deg, rgba(255,92,108,.13) 0%, {C['surface']} 45%); }}
[class*="st-key-hero-high"] {{ border-left: 6px solid {C['high']};
  background: linear-gradient(100deg, rgba(255,138,76,.12) 0%, {C['surface']} 45%); }}
[class*="st-key-hero-medium"] {{ border-left: 6px solid {C['medium']};
  background: linear-gradient(100deg, rgba(242,181,58,.11) 0%, {C['surface']} 45%); }}
[class*="st-key-hero-safe"], [class*="st-key-hero-low"] {{ border-left: 6px solid {C['safe']};
  background: linear-gradient(100deg, rgba(52,199,123,.10) 0%, {C['surface']} 45%); }}
.pg-verdict {{ font-size: 26px; font-weight: 700; line-height: 1.15; margin: 2px 0 6px; }}
.pg-score {{ display: flex; align-items: baseline; gap: 4px; line-height: 1; }}
.pg-score .n {{ font-size: 48px; font-weight: 700; letter-spacing: -.02em; }}
.pg-score .d {{ font-size: 15px; color: {C['text2']}; }}
.pg-bar {{ height: 6px; border-radius: 3px; background: {C['surface2']}; margin-top: 10px; overflow: hidden; }}
.pg-bar > span {{ display: block; height: 100%; border-radius: 3px; }}
.pg-sub {{ font-size: 12.5px; color: {C['text2']}; margin-top: 6px; }}

/* ---------- email list items ---------- */
[class*="st-key-mail-"] {{ border: 1px solid transparent; border-left: 3px solid {C['border']};
  border-radius: 8px; padding: 8px 10px 8px 12px; gap: 2px !important; transition: background .15s ease; }}
[class*="st-key-mail-"]:hover {{ background: #161D27; }}
[class*="st-key-mail-critical"] {{ border-left-color: {C['critical']}; }}
[class*="st-key-mail-high"] {{ border-left-color: {C['high']}; }}
[class*="st-key-mail-medium"] {{ border-left-color: {C['medium']}; }}
[class*="st-key-mail-safe"], [class*="st-key-mail-low"] {{ border-left-color: {C['safe']}; }}
[class*="st-key-mail-"][class*="-sel-"] {{ background: {C['surface2']}; border-color: {C['primary']}; }}
[class*="st-key-mail-"] button {{ justify-content: flex-start; padding: 0; min-height: 0; border: 0; }}
[class*="st-key-mail-"] button p {{ white-space: normal; text-align: left; display: -webkit-box;
  -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; font-size: 13.5px;
  line-height: 1.35; font-weight: 500; color: {C['text']}; }}
[class*="st-key-mail-"][class*="-unread-"] button p {{ font-weight: 700; }}
[class*="st-key-mail-"][class*="-new-"] {{ animation: pg-flash 2.6s ease-out 1; }}
@keyframes pg-flash {{ 0% {{ background: rgba(91,155,255,.30); }} 100% {{ background: transparent; }} }}

/* ---------- cards ---------- */
[class*="st-key-card-"] {{ border: 1px solid {C['border']}; border-radius: 12px; padding: 16px 18px;
  background: {C['surface']}; }}
@media (prefers-reduced-motion: reduce) {{ * {{ animation: none !important; transition: none !important; }} }}
</style>
"""


def inject_css() -> None:
    st.html(CSS)


def _hash(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()[:10]


# ---------------------------------------------------------------- text helpers
def label_badge(label: str | None, severity: str | None = None) -> str:
    """Markdown badge: icon + text + colour (never colour alone)."""
    if not label:
        return ":gray-badge[:material/progress_activity: Analysing]"
    color, icon, _ = LABEL_META.get(label, ("gray", "help", "low"))
    return f":{color}-badge[:material/{icon}: {label}{' · ' + severity if severity else ''}]"


def status_badge(status: str) -> str:
    color, icon, text = STATUS_META.get(status, ("gray", "help", status))
    return f":{color}-badge[:material/{icon}: {text}]"


def ago(ts: float) -> str:
    s = int(time.time() - ts)
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{s // 60}m ago"
    if s < 86400:
        return f"{s // 3600}h ago"
    return f"{s // 86400}d ago"


def eyebrow(text: str, key: str) -> None:
    with st.container(key=f"eyebrow-{key}"):
        st.markdown(text)


# ---------------------------------------------------------------- building blocks
def metric_tile(label: str, value, icon: str | None = None, help: str | None = None) -> None:
    st.metric(label, value, icon=f":material/{icon}:" if icon else None, help=help, border=True)


def signal_chip(text: str, color: str = "gray", icon: str = "flag", help: str | None = None) -> None:
    st.badge(text, icon=f":material/{icon}:", color=color, help=help)  # type: ignore[arg-type]


def signal_chips(signals: list[tuple[str, str, str]]) -> None:
    with st.container(horizontal=True, gap="small"):
        for text, color, icon in signals:
            signal_chip(text, color, icon)


def verdict_card(v: dict, key: str, actions=None) -> None:
    """Hero: verdict (icon + words), score with severity bar, confidence/mode/time, primary actions.

    `actions` is a callable that renders the action buttons inside the card's right column.
    """
    color, icon, sev_tok = LABEL_META.get(v["classification"], ("gray", "help", "low"))
    hue = C[sev_tok]
    with st.container(key=f"hero-{sev_tok}-{key}"):  # report key keeps it unique when 2 reports are on screen
        a, b, c = st.columns([2.2, 1.3, 1.6], vertical_alignment="center", gap="large")
        with a:
            st.markdown(f":{color}-badge[:material/{icon}: {v['severity']} severity]")
            st.html(f"<div class='pg-verdict' style='color:{hue}'>{v['classification']}</div>")
            mode = "Deep multi-agent investigation" if v.get("deep_analysis") else "Fast ML scan"
            st.markdown(f":material/target: **{v['confidence']:.0%}** confidence &nbsp;·&nbsp; "
                        f":material/hub: {mode} &nbsp;·&nbsp; :material/timer: "
                        f"{v.get('timings_ms', {}).get('total_ms', 0) / 1000:.1f}s", help=TIP_CONFIDENCE)
        with b:
            score = int(v["risk_score"])
            st.html(f"<div class='pg-score' aria-label='Risk score {score} out of 100'><span class='n' "
                    f"style='color:{hue}'>{score}</span><span class='d'>/ 100 risk</span></div>"
                    f"<div class='pg-bar' role='presentation'><span style='width:{score}%;background:{hue}'>"
                    f"</span></div>")
        with c:
            if actions:
                actions()


def email_list_item(e: dict, selected: bool, unread: bool, new: bool, on_click, args) -> None:
    """Sidebar/list row: severity stripe, 2-line subject, sender, relative time, score, unread state."""
    sev_tok = LABEL_META.get(e.get("label") or "", (None, None, "none"))[2] if e.get("status") == "done" else "none"
    k = (f"mail-{sev_tok}-{'sel' if selected else 'x'}-{'unread' if unread else 'read'}-"
         f"{'new' if new else 'old'}-{_hash(e['message_id'])}")
    with st.container(key=k):
        dot = ":blue[:material/fiber_manual_record:] " if unread else ""
        st.button(f"{dot}{e['subject'] or '(no subject)'}", key=f"open-{_hash(e['message_id'])}", type="tertiary",
                  width="stretch", on_click=on_click, args=args,
                  help=f"{e.get('sender') or ''}")
        meta = st.container(horizontal=True, vertical_alignment="center", gap="small", wrap=False)
        sender = (e.get("sender") or "").split("<")[0].strip().strip('"') or (e.get("sender") or "")
        meta.caption(f"{sender[:26]} · {ago(e['received_at'])}", width="stretch")
        if e.get("status") == "done":
            color, icon, _ = LABEL_META.get(e["label"], ("gray", "help", "low"))
            meta.markdown(f":{color}-badge[:material/{icon}: {e['risk_score']}]", width="content")
        else:
            meta.markdown(status_badge(e.get("status") or ""), width="content")
