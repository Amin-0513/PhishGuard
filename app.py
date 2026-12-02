"""PhishGuard AI - overview dashboard.   Run:  streamlit run app.py"""
from __future__ import annotations

import os


import pandas as pd
import plotly.express as px
import streamlit as st
from streamlit_autorefresh import st_autorefresh


from phishguard import config, store
from phishguard.agents import llm
from phishguard.theme import C, LABEL_META, email_list_item, inject_css, metric_tile
from phishguard.ui import monitor_status, open_report, report_dialog

st.set_page_config(page_title="PhishGuard AI", page_icon=":material/shield:", layout="wide")
inject_css()
cfg = config.load()


@st.cache_resource(show_spinner="Starting inbox monitor…")
def start_worker():
    """One background IMAP monitor per Streamlit server (set PHISHGUARD_WORKER=0 to run it separately)."""
    if os.getenv("PHISHGUARD_WORKER", "1") == "0":
        return None
    from phishguard.worker import InboxMonitor

    m = InboxMonitor()
    m.start()
    return m


start_worker()

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown("### :material/shield: PhishGuard AI")
    monitor_status()
    auto = st.toggle("Live updates", value=True, help="Refresh every few seconds as new mail arrives")
    if auto and not st.session_state.get("dialog_mid"):  # pause while a report popup is open
        st_autorefresh(interval=cfg["ui"]["auto_refresh_sec"] * 1000, key="refresh")
    with st.expander("System checks", icon=":material/settings:"):
        for k, ok in config.check().items():
            st.markdown(f"{':green[:material/check_circle:]' if ok else ':red[:material/cancel:]'} {k}")
        if llm.available():
            for name, ok in llm.status().items():
                st.markdown(f"{':green[:material/check_circle:]' if ok == '✅' else ':red[:material/cancel:]'} {name}")
        else:
            st.caption("No Groq key: agents use rule-based fallback.")
    with st.expander("Danger zone", icon=":material/delete:"):
        if st.button("Clear all analysed emails", type="primary"):
            store.delete_all()
            st.rerun()

# ---------------------------------------------------------------- header + KPIs
emails = store.list_emails(cfg["ui"]["page_size"])
st.markdown("## Threat overview")
st.caption("Every incoming email is scanned by your ML models; anything suspicious is investigated by the AI agents.")
df = pd.DataFrame(emails)
counts = df["label"].value_counts().to_dict() if len(df) else {}
with st.container(horizontal=True, gap="small"):
    metric_tile("Analysed", len(df), "mail")
    for lab in ["Malicious", "Phishing", "Suspicious", "Legitimate"]:
        metric_tile(lab, counts.get(lab, 0), LABEL_META[lab][1])

if not len(df):
    st.info("Connect Gmail in `.env` to scan your inbox live, or open **Analyze Email** to test a sample.",
            title="No emails yet", icon=":material/inbox:")
    st.stop()

# ---------------------------------------------------------------- list + chart
left, right = st.columns([2.4, 1], gap="large")
with left:
    st.markdown("#### Latest emails")
    st.caption("Select an email to run a fresh investigation and open its report.")
    seen = st.session_state.setdefault("seen", set())
    for e in emails[:25]:
        email_list_item(e, selected=False, unread=e["message_id"] not in seen, new=False,
                        on_click=lambda m: (seen.add(m), open_report(m)), args=(e["message_id"],))
with right:
    done = df[df["label"].notna()]
    if len(done):
        st.markdown("#### By verdict")
        fig = px.pie(done, names="label", hole=0.62, color="label",
                     color_discrete_map={"Legitimate": C["safe"], "Suspicious": C["medium"],
                                         "Phishing": C["high"], "Malicious": C["critical"]})
        fig.update_traces(textinfo="value", textfont_size=13, marker_line_color=C["bg"], marker_line_width=2)
        fig.update_layout(height=280, margin=dict(l=0, r=0, t=0, b=0), paper_bgcolor="rgba(0,0,0,0)",
                          font_color=C["text2"], legend=dict(orientation="h", y=-0.1))
        st.plotly_chart(fig, config={"displayModeBar": False})
    st.page_link("pages/3_Real_Time_Email.py", label="Open live inbox", icon=":material/inbox:")
    st.page_link("pages/2_Reports.py", label="All reports", icon=":material/folder_open:")

if st.session_state.get("dialog_mid"):
    report_dialog(st.session_state["dialog_mid"])
