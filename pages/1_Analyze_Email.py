"""Manual analysis: upload a .eml, paste text, or try a bundled sample."""
from __future__ import annotations

import streamlit as st

from phishguard import config, pipeline
from phishguard.ingest.parser import from_text, parse_bytes
from phishguard.theme import inject_css
from phishguard.ui import monitor_status, render_report, report_dialog

st.set_page_config(page_title="Analyze email · PhishGuard AI", page_icon=":material/search:", layout="wide")
inject_css()
cfg = config.load()
with st.sidebar:
    monitor_status()

st.markdown("## :material/search: Analyze an email")
st.caption("Check a suspicious email without connecting Gmail. Nothing is clicked or opened.")
st.caption("Results here are for checking one email by hand; they are not added to the live dashboards.")

deep = st.toggle("Always run the full agent investigation", value=False,
                 help="By default the agents only run when the ML scan finds something suspicious.")
tab_up, tab_paste = st.tabs([":material/upload_file: Upload .eml", ":material/content_paste: Paste"])
email = None
with tab_up:
    up = st.file_uploader("Email file (.eml)", type=["eml"])
    if st.button("Analyze file", type="primary", disabled=up is None, icon=":material/play_arrow:"):
        email = parse_bytes(up.getvalue(), source="manual")
with tab_paste:
    c1, c2 = st.columns(2)
    sender = c1.text_input("From", "unknown@manual.local")
    subject = c2.text_input("Subject")
    body = st.text_area("Body (plain text or HTML)", height=200)
    if st.button("Analyze text", type="primary", disabled=not body.strip(), icon=":material/play_arrow:"):
        email = from_text(subject, body, sender)

if email is not None:
    with st.status("Scanning with ML models, then agents if needed…", expanded=False) as s:
        v = pipeline.analyse(email, force_deep=deep)
        s.update(label="Analysis complete" if v else "Analysis failed", state="complete" if v else "error")
    st.session_state["last_mid"] = email.message_id

if st.session_state.get("last_mid"):
    st.divider()
    render_report(st.session_state["last_mid"], key="manual")

if st.session_state.get("dialog_mid"):
    report_dialog(st.session_state["dialog_mid"])
