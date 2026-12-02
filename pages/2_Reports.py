"""Reports: every analysed email's incident report, in the app."""
from __future__ import annotations

from datetime import datetime

import pandas as pd
import streamlit as st

from phishguard import config, store
from phishguard.theme import LABEL_META, inject_css, metric_tile
from phishguard.ui import monitor_status, render_report, report_dialog

st.set_page_config(page_title="Reports · PhishGuard AI", page_icon=":material/folder_open:", layout="wide")
inject_css()
cfg = config.load()
with st.sidebar:
    monitor_status()

st.markdown("## :material/folder_open: Reports")
emails = [e for e in store.list_emails(500) if e["status"] in ("done", "error", "investigating", "stage1")]
if not emails:
    st.info("A report appears here for every email once it has been analysed.", title="No reports yet",
            icon=":material/description:")
    st.stop()

df = pd.DataFrame(emails)
counts = df["label"].value_counts().to_dict()
with st.container(horizontal=True, gap="small"):
    metric_tile("Reports", len(df), "description")
    for lab in ["Malicious", "Phishing", "Suspicious", "Legitimate"]:
        metric_tile(lab, counts.get(lab, 0), LABEL_META[lab][1])

f1, f2 = st.columns([2, 3], vertical_alignment="bottom")
labels = f1.pills("Show", ["Malicious", "Phishing", "Suspicious", "Legitimate"], selection_mode="multi",
                  default=["Malicious", "Phishing", "Suspicious"], key="rep_filter")
shown = [e for e in emails if not labels or e["label"] in labels or e["label"] is None]
if not shown:
    st.caption("No reports match this filter.")
    st.stop()


def fmt(e: dict) -> str:
    when = datetime.fromtimestamp(e["received_at"]).strftime("%d %b %H:%M")
    risk = f"{e['risk_score']:>3}" if e["risk_score"] is not None else "  –"
    return f"{risk} · {(e['label'] or e['status']).upper():<10} · {when} · {(e['subject'] or '(no subject)')[:70]}"


ids = [e["message_id"] for e in shown]
pre = st.session_state.get("report_mid")
choice = f2.selectbox("Report", ids, index=ids.index(pre) if pre in ids else 0,
                      format_func=lambda m: fmt(next(e for e in shown if e["message_id"] == m)))
st.session_state["report_mid"] = choice
st.divider()
render_report(choice, key="rep")

if st.session_state.get("dialog_mid"):
    report_dialog(st.session_state["dialog_mid"])
