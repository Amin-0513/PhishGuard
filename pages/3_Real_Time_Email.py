"""Live inbox: email list (left, grouped by day) + selected report (right)."""
from __future__ import annotations

from datetime import date, datetime, timedelta

import streamlit as st
from streamlit_autorefresh import st_autorefresh

from phishguard import config, store
from phishguard.theme import email_list_item, inject_css
from phishguard.ui import monitor_status, render_report, report_dialog

st.set_page_config(page_title="Live inbox · PhishGuard AI", page_icon=":material/inbox:", layout="wide")
inject_css()
cfg = config.load()
ss = st.session_state
seen: set = ss.setdefault("seen", set())          # opened in this session -> "read"
known: set | None = ss.get("known_ids")           # ids present on the previous run -> detect new mail


def pick(mid: str) -> None:
    ss["live_mid"] = mid
    seen.add(mid)


def bucket(ts: float) -> str:
    d, today = datetime.fromtimestamp(ts).date(), date.today()
    if d == today:
        return "Today"
    if d == today - timedelta(days=1):
        return "Yesterday"
    return "Previous 7 days" if d > today - timedelta(days=7) else "Older"


emails = store.list_emails(500)
ids = {e["message_id"] for e in emails}
new_ids = (ids - known) if known is not None else set()
ss["known_ids"] = ids
for e in emails:
    if e["message_id"] in new_ids:
        st.toast(f"New email: {(e['subject'] or '(no subject)')[:60]}", icon=":material/mark_email_unread:")

with st.sidebar:
    monitor_status()
    live = st.toggle("Live updates", value=True, key="live_auto", help="Refresh every few seconds")
if live and not ss.get("dialog_mid"):
    st_autorefresh(interval=cfg["ui"]["auto_refresh_sec"] * 1000, key="live_refresh")

if not emails:
    st.markdown("## :material/inbox: Live inbox")
    st.info("New Gmail emails appear here within seconds of arriving. Check the inbox monitor status in the "
            "sidebar if nothing shows up.", title="Inbox is empty", icon=":material/inbox:")
    st.stop()

left, right = st.columns([1.1, 3], gap="large")

with left:
    unread = sum(1 for e in emails if e["message_id"] not in seen)
    st.markdown(f"#### :material/inbox: Inbox &nbsp;:blue-badge[{unread} unread]")
    q = st.text_input("Search", placeholder="Search subject or sender", key="live_q", label_visibility="collapsed",
                      icon=":material/search:")
    only = st.pills("Verdict", ["Malicious", "Phishing", "Suspicious", "Legitimate"], selection_mode="multi",
                    key="live_filter", label_visibility="collapsed")
    shown = [e for e in emails if (not only or e["label"] in only)
             and (not q or q.lower() in f"{e['subject']} {e['sender']}".lower())]
    if shown and ss.get("live_mid") not in ids:
        pick(shown[0]["message_id"])
    with st.container(height=660, border=False):
        current = None
        for e in shown:
            b = bucket(e["received_at"])
            if b != current:
                current = b
                st.caption(f"**{b.upper()}**")
            email_list_item(e, selected=e["message_id"] == ss.get("live_mid"), unread=e["message_id"] not in seen,
                            new=e["message_id"] in new_ids, on_click=pick, args=(e["message_id"],))
        if not shown:
            st.caption("No emails match your search.")
    st.caption(f"{len(shown)} of {len(emails)} emails")

with right:
    if ss.get("live_mid"):
        render_report(ss["live_mid"], key="live")

if ss.get("dialog_mid"):
    report_dialog(ss["dialog_mid"])
