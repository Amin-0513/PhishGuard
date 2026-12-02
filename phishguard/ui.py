"""Report views shared by app.py and pages/. Email HTML is never rendered - text only.

Hierarchy (first 3 s -> why -> raw detail):
  1. verdict hero  (verdict, severity, risk score, primary actions)
  2. "Why it's flagged" signal chips (3-5)
  3. What we found (plain-English explanation)  |  What to do (numbered actions)
  4. Detail tabs: Evidence · Links · Headers · Agent trace · Email text · Feedback
"""
from __future__ import annotations

import re
from datetime import datetime

import pandas as pd
import streamlit as st

from . import store
from .theme import LABEL_META, eyebrow, label_badge, signal_chips, verdict_card

# kept for backwards compatibility (pages import these names)
LABEL_ICON = {k: f":material/{v[1]}:" for k, v in LABEL_META.items()}


def badge(label: str | None, severity: str | None) -> str:
    return label_badge(label, severity)


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


# ---------------------------------------------------------------- agent trace vocabulary
STAGE_META = {  # stage -> (Material icon, label)
    "received": ("inbox", "Email received"),
    "stage1": ("bolt", "ML scan · spam + phishing-link models"),
    "plan": ("account_tree", "Supervisor · plan"),
    "email_analysis:start": ("mail", "Email agent · started"),
    "email_analysis:done": ("mail", "Email agent · finding"),
    "url_domain:start": ("link", "URL & domain agent · started"),
    "url_domain:done": ("link", "URL & domain agent · finding"),
    "threat_intel:start": ("travel_explore", "Threat-intel agent · started"),
    "threat_intel:done": ("travel_explore", "Threat-intel agent · finding"),
    "tool:whois": ("dns", "Tool · WHOIS lookup"),
    "tool:fetch_page": ("language", "Tool · page fetch + re-score"),
    "tool:safe_browsing": ("shield", "Tool · Google Safe Browsing"),
    "evidence_verifier:iteration": ("fact_check", "Verifier · cross-check round"),
    "evidence_verifier:done": ("fact_check", "Verifier · result"),
    "risk_assessment": ("speed", "Risk score"),
    "reporting:done": ("summarize", "Report written"),
    "done": ("check_circle", "Completed"),
    "error": ("error", "Error"),
    "action:quarantined": ("move_to_inbox", "Action · moved to quarantine"),
    "action:failed": ("report", "Action · failed"),
}


def stage_icon(stage: str) -> str:
    return f":material/{STAGE_META.get(stage, ('smart_toy', ''))[0]}:"


def stage_title(stage: str) -> str:
    label = STAGE_META.get(stage, (None, stage.replace(":", " · ").replace("_", " ").capitalize()))[1]
    return f"{stage_icon(stage)} {label}"


def _nice_key(k: str) -> str:
    k = k.replace("_ms", " (ms)").replace("_", " ")
    return k[:1].upper() + k[1:]


def _nice_val(v) -> str:
    if v is None:
        return "—"
    if isinstance(v, bool):
        return "Yes" if v else "No"
    if isinstance(v, float):
        return f"{v:.2f}" if v <= 1 else f"{v:,.1f}"
    if isinstance(v, list):
        return ", ".join(_nice_val(x) for x in v) or "—"
    if isinstance(v, dict):
        return "; ".join(f"{_nice_key(a)}: {_nice_val(b)}" for a, b in v.items()) or "—"
    return str(v)


def kv_table(d: dict) -> None:
    st.dataframe(pd.DataFrame({"Field": [_nice_key(k) for k in d], "Value": [_nice_val(v) for v in d.values()]}),
                 hide_index=True)


def render_payload(stage: str, p) -> None:
    """Readable rendering of an agent/tool event payload (no raw JSON)."""
    if not p:
        st.caption("No details.")
        return
    if stage == "stage1":
        m = st.columns(3)
        m[0].metric("Spam probability", f"{p.get('spam_prob', 0):.0%}")
        m[1].metric("Top link phishing", f"{p.get('max_phish_prob', 0):.0%}")
        m[2].metric("Links found", p.get("links", 0))
        for f in p.get("header_flags", []):
            st.markdown(f":orange[:material/warning:] {f}")
        st.caption(" · ".join(f"{_nice_key(k)} {v:.0f}" for k, v in p.items() if k.endswith("_ms")))
    elif stage == "risk_assessment":
        m = st.columns(4)
        m[0].metric("Score", f"{p['score']}/100")
        m[1].metric("Label", p["label"])
        m[2].metric("Severity", p["severity"])
        m[3].metric("AI adjustment", f"{p.get('llm_adjust', 0):+d}")
        comp = pd.DataFrame({"Signal": [_nice_key(k) for k in p["components"]], "Points": list(p["components"].values())})
        st.dataframe(comp[comp["Points"] > 0], hide_index=True,
                     column_config={"Points": st.column_config.ProgressColumn("Points", min_value=0, max_value=40,
                                                                              format="%.1f", color="orange")})
        for r in p.get("rules_applied", []):
            st.markdown(f":material/rule: {r}")
    elif stage == "tool:safe_browsing":
        st.markdown(f"**Checked:** {'Yes' if p.get('checked') else 'No'}" + (f" · {p['error']}" if p.get("error") else ""))
        if p.get("matches"):
            st.dataframe(pd.DataFrame([{"URL (defanged)": defang(u), "Threat": ", ".join(t)}
                                       for u, t in p["matches"].items()]), hide_index=True)
        else:
            st.caption("No blocklist matches.")
    elif isinstance(p, dict) and all(isinstance(v, dict) for v in p.values()):
        df = pd.DataFrame.from_dict(p, orient="index")
        df.index = [defang(i) if i.startswith("http") else i for i in df.index]
        df = df.map(_nice_val)
        df.columns = [_nice_key(c) for c in df.columns]
        st.dataframe(df)
    elif isinstance(p, dict):
        if "summary" in p:
            st.write(p["summary"])
            rest = {k: v for k, v in p.items() if k != "summary"}
            if rest:
                st.caption(" · ".join(f"{_nice_key(k)}: {_nice_val(v)}" for k, v in rest.items()))
        elif "notes" in p:
            st.write(p["notes"])
            st.caption(f"Suggested score adjustment: {p.get('risk_adjust', 0):+d}")
        else:
            kv_table(p)
    else:
        st.write(_nice_val(p))


def agent_trace(message_id: str) -> None:
    events = store.get_events(message_id)
    if not events:
        st.caption("No agent activity recorded.")
        return
    t0 = events[0]["ts"]
    for ev in events:
        label = STAGE_META.get(ev["stage"], (None, ev["stage"]))[1]
        with st.expander(f"{label}  ·  +{ev['ts'] - t0:.1f}s", icon=stage_icon(ev["stage"])):
            render_payload(ev["stage"], ev["payload"])


# ---------------------------------------------------------------- "why it's flagged"
def signals(v: dict, ml: dict, parsed: dict) -> list[tuple[str, str, str]]:
    """3-5 scannable chips (text, colour, icon), most important first."""
    out: list[tuple[str, str, str]] = []
    h = ml.get("header") or {}
    for k in ("spf", "dkim", "dmarc"):
        if h.get(k) in ("fail", "softfail", "permerror"):
            out.append((f"{k.upper()} {h[k]}", "red", "gpp_bad"))
    if (v.get("risk_score") or 0) >= 30:
        for e in v.get("evidence") or []:
            if e["type"] == "threat_intel":
                out.append(("Safe Browsing hit", "red", "shield"))
                break
    top = max([ml.get("max_phish_prob") or 0], default=0)
    if top >= 0.5:
        out.append((f"Phishing link {top:.0%}", "orange", "link_off"))
    if h.get("lookalike_domain"):
        out.append((f"Look-alike of {h['lookalike_domain']}", "orange", "content_copy"))
    if h.get("reply_to_mismatch"):
        out.append(("Reply-To mismatch", "orange", "alternate_email"))
    if h.get("display_name_spoof"):
        out.append(("Display-name spoof", "orange", "badge"))
    for e in v.get("evidence") or []:
        if e["type"] == "whois" and "registered only" in e["detail"]:
            days = re.search(r"(\d+) days", e["detail"])
            out.append((f"Domain {days.group(1)}d old" if days else "New domain", "orange", "new_releases"))
            break
    tlds = {m.group(1) for lk in ml.get("links") or [] for x in lk["heuristics"]
            if (m := re.search(r"high-abuse TLD (\.\S+)", x))}
    for t in sorted(tlds)[:1]:
        out.append((f"{t} TLD", "yellow", "public"))
    lure_chip = {"urgency": ("Urgency pressure", "timer"), "threat of loss": ("Threatens loss", "lock"),
                 "credential / payment request": ("Asks for credentials", "password"),
                 "prize / money bait": ("Prize / money bait", "paid"), "generic greeting": ("Generic greeting",
                                                                                         "person_off"),
                 "dangerous attachment": ("Dangerous attachment", "attach_file")}
    for lure in ml.get("content_lures") or []:
        text, icon = lure_chip.get(lure, (lure, "chat"))
        out.append((text, "orange" if lure.startswith(("credential", "dangerous")) else "yellow", icon))
    words = ml.get("body_words") or 0
    spam_sig = (ml.get("spam_prob") or 0) * (min(1.0, words / 25) if words else 1.0)
    if spam_sig >= 0.7:
        out.append((f"Spam language {ml['spam_prob']:.0%}", "yellow", "campaign"))
    if any("URL shortener" in x for lk in ml.get("links") or [] for x in lk["heuristics"]):
        out.append(("URL shortener", "yellow", "short_text"))
    seen, chips = set(), []
    for c in out:
        if c[0] not in seen:
            seen.add(c[0])
            chips.append(c)
    if ml.get("sender_authenticated"):
        chips = chips[:4] + [("Sender verified (DMARC)", "green", "verified_user")]
    return chips[:5] or [("No risk signals", "green", "check_circle")]


# ---------------------------------------------------------------- hero actions
def _hero_actions(message_id: str, row: dict, key: str, in_dialog: bool) -> None:
    from .worker import is_quarantined, quarantine_message

    q_done = is_quarantined(message_id)
    if row.get("source") == "imap" and not q_done:
        with st.popover("Quarantine", icon=":material/move_to_inbox:", type="primary", width="stretch",
                        key=f"{key}-qpop"):
            st.markdown("Move this email out of the inbox into the quarantine folder?")
            if st.button("Move to quarantine", type="primary", key=f"{key}-qgo", icon=":material/move_to_inbox:"):
                ok, msg = quarantine_message(message_id)
                (st.success if ok else st.error)(msg)
    elif q_done:
        st.button("Quarantined", icon=":material/check:", disabled=True, width="stretch", key=f"{key}-qdone")
    else:
        st.button("Quarantine", icon=":material/move_to_inbox:", disabled=True, width="stretch", key=f"{key}-qna",
                  help="Only for emails read from the live Gmail inbox.")
    c1, c2 = st.columns(2, gap="small")
    if c1.button("Report", icon=":material/flag:", width="stretch", key=f"{key}-rep",
                 help="Confirm this email is phishing"):
        store.add_feedback(message_id, row.get("label") != "Legitimate", "Phishing", "reported by user")
        st.toast("Reported as phishing. Thanks.", icon=":material/flag:")
    if c2.button("Mark safe", icon=":material/verified_user:", width="stretch", key=f"{key}-safe",
                 help="Tell PhishGuard this email is legitimate"):
        store.add_feedback(message_id, row.get("label") == "Legitimate", "Legitimate", "marked safe by user")
        st.toast("Marked as safe. Thanks.", icon=":material/verified_user:")
    if not in_dialog:
        st.button("Re-run investigation", icon=":material/refresh:", type="tertiary", width="stretch",
                  key=f"{key}-rerun", on_click=open_report, args=(message_id,))


# ---------------------------------------------------------------- the report
def render_report(message_id: str, key: str = "r", in_dialog: bool = False) -> None:
    row = store.get_email(message_id)
    if not row:
        st.warning("This email no longer exists.", icon=":material/search_off:")
        return
    parsed, ml, v = row.get("parsed") or {}, row.get("stage1") or {}, row.get("verdict")

    # header
    st.markdown(f"### {parsed.get('subject') or row.get('subject') or '(no subject)'}")
    received = datetime.fromtimestamp(row["received_at"]).strftime("%d %b %Y, %H:%M")
    st.caption(f":material/person: {parsed.get('sender', row.get('sender'))} &nbsp;·&nbsp; "
               f":material/schedule: {received} &nbsp;·&nbsp; :material/input: {row.get('source')}")

    if row["status"] == "error":
        st.error(f"{row.get('error')}\n\nRe-run the investigation to try again.", title="Analysis failed",
                 icon=":material/error:")
    if not v:
        st.info("The agents are still working. This view updates by itself.", title="Investigating",
                icon=":material/progress_activity:")
        agent_trace(message_id)
        return

    # 1. hero
    verdict_card(v, key, actions=lambda: _hero_actions(message_id, row, key, in_dialog))

    # 2. why
    eyebrow("Why it's flagged" if v["classification"] != "Legitimate" else "Checks passed", f"why-{key}")
    signal_chips(signals(v, ml, parsed))

    # 3. what we found / what to do
    a, b = st.columns([3, 2], gap="medium")
    with a, st.container(border=True, height="stretch"):
        eyebrow(":material/description: What we found", f"found-{key}")
        st.write(v["explanation"])
    with b, st.container(border=True, height="stretch"):
        eyebrow(":material/checklist: What to do", f"todo-{key}")
        st.markdown("\n".join(f"{i}. {x}" for i, x in enumerate(v["recommended_actions"], 1)))

    # 4. detail
    links = ml.get("links") or []
    t_ev, t_links, t_hdr, t_trace, t_text, t_fb = st.tabs([
        f":material/fact_check: Evidence ({len(v['evidence'])})",
        f":material/link: Links ({len(links)})",
        ":material/mail_lock: Headers",
        ":material/account_tree: Agent trace",
        ":material/notes: Email text",
        ":material/rate_review: Feedback"])
    with t_ev:
        if v["evidence"]:
            ev = pd.DataFrame(v["evidence"])[["weight", "type", "source", "detail"]]
            ev["weight"] = ev["weight"].map({"high": "▲ High", "medium": "■ Medium", "low": "▽ Low"})
            st.dataframe(ev, hide_index=True, column_config={
                "weight": st.column_config.Column("Weight", width="small"),
                "detail": st.column_config.TextColumn("Detail", width="large")})
        else:
            st.caption("No risk indicators found.")
        if v.get("malicious_links"):
            st.markdown("**High-risk links** · defanged, safe to copy")
            for u in v["malicious_links"]:
                st.code(defang(u), language=None)
    with t_links:
        if links:
            st.dataframe(pd.DataFrame([{
                "URL (defanged)": defang(lk["url"])[:150],
                "Risk": lk.get("effective_prob") if lk.get("effective_prob") is not None else lk["phish_prob"],
                "Own domain": "✓ sender's" if lk.get("first_party") else "third-party",
                "Model (URL only)": lk["phish_prob"],
                "Flags": "; ".join(lk["heuristics"])} for lk in links]), hide_index=True, column_config={
                "Risk": st.column_config.ProgressColumn(
                    "Risk", min_value=0, max_value=1, format="percent", color="red",
                    help="Adjusted link risk: model score, discounted for the verified sender's own links and "
                         "raised only when a real red flag backs it up"),
                "Model (URL only)": st.column_config.NumberColumn(
                    "Model (URL only)", format="percent",
                    help="Raw DistilBERT score on the URL alone. It over-flags long tracking links."),
                "URL (defanged)": st.column_config.TextColumn("URL (defanged)", width="large")})
        else:
            st.caption("No links in this email.")
    with t_hdr:
        h = ml.get("header") or {}
        with st.container(horizontal=True, gap="small"):
            for k in ("spf", "dkim", "dmarc"):
                val = h.get(k) or "none"
                color = "green" if val == "pass" else "red" if val in ("fail", "softfail", "permerror") else "gray"
                icon = "check_circle" if val == "pass" else "cancel" if color == "red" else "remove"
                st.badge(f"{k.upper()} {val}", color=color, icon=f":material/{icon}:")
        for f in h.get("flags", []):
            st.markdown(f":orange[:material/warning:] {f}")
        hdrs = parsed.get("headers", {})
        if hdrs:
            st.dataframe(pd.DataFrame({"Header": list(hdrs), "Value": [str(x)[:300] for x in hdrs.values()]}),
                         hide_index=True)
    with t_trace:
        st.caption("Agents: " + ", ".join(v.get("agents_used", [])))
        agent_trace(message_id)
    with t_text:
        st.caption("Shown as plain text. Links and HTML are never rendered.")
        st.code((parsed.get("text") or "")[:20000], language=None, wrap_lines=True)
        if parsed.get("attachments"):
            st.markdown("**Attachments:** " + ", ".join(f"`{a['filename']}`" for a in parsed["attachments"]))
    with t_fb:
        c1, c2 = st.columns(2, vertical_alignment="bottom")
        if c1.button("Verdict is right", icon=":material/thumb_up:", key=f"{key}-ok"):
            store.add_feedback(message_id, True)
            st.toast("Thanks for the feedback.", icon=":material/thumb_up:")
        true = c2.selectbox("Correct label", ["Legitimate", "Suspicious", "Phishing", "Malicious"], key=f"{key}-lbl")
        if c2.button("Verdict is wrong", icon=":material/thumb_down:", key=f"{key}-bad"):
            store.add_feedback(message_id, False, true)
            st.toast("Saved. This helps retrain the models.", icon=":material/thumb_down:")


render_detail = render_report


# ---------------------------------------------------------------- shared sidebar status
MONITOR_META = {"watching": ("green", "sensors", "Live"), "starting": ("blue", "progress_activity", "Starting"),
                "connecting": ("blue", "progress_activity", "Connecting"), "reconnecting": ("orange", "sync_problem",
                "Reconnecting"), "error": ("red", "error", "Error"), "disabled": ("gray", "link_off", "Not connected"),
                "stopped": ("gray", "stop_circle", "Stopped")}


def monitor_status() -> None:
    """Inbox-monitor state with explicit error / not-connected states."""
    import time

    ws = store.get_worker_status()
    if not ws:
        st.badge("Inbox monitor off", color="gray", icon=":material/link_off:")
        return
    color, icon, text = MONITOR_META.get(ws["state"], ("gray", "help", ws["state"]))
    if ws["state"] == "error":
        st.error(ws.get("detail") or "Unknown error", title="Inbox monitor: error", icon=":material/error:")
    elif ws["state"] == "disabled":
        st.warning("Add EMAIL_USER and EMAIL_APP_PASSWORD to .env to watch Gmail live.", title="Gmail not connected",
                   icon=":material/link_off:")
    else:
        st.badge(f"Inbox {text.lower()} · {int(time.time() - ws['ts'])}s", color=color,  # type: ignore[arg-type]
                 icon=f":material/{icon}:", help=ws.get("detail") or None)


# ---------------------------------------------------------------- report popup
def open_report(message_id: str) -> None:
    """Button callback: open the popup and (re)start a fresh investigation for this email."""
    st.session_state["dialog_mid"] = message_id
    st.session_state["dialog_started"] = None


def _close_report() -> None:
    st.session_state.pop("dialog_mid", None)
    st.session_state.pop("dialog_started", None)


def _run_with_progress(message_id: str) -> None:
    """Run the agent investigation in a thread and stream each step (loading state, ~15-20 s)."""
    import threading
    import time

    from . import pipeline
    from .schemas import ParsedEmail

    row = store.get_email(message_id)
    if not row or not row.get("parsed"):
        st.warning("This email is still queued. Try again in a few seconds.", icon=":material/schedule:")
        return
    email = ParsedEmail.model_validate(row["parsed"])
    store.clear_events(message_id)
    worker = threading.Thread(target=pipeline.analyse, args=(email, True), daemon=True)
    expected, t0, ok = 20, time.time(), False
    with st.spinner("Investigating this email…", show_time=True):
        bar = st.progress(0, text="Starting agents…")
        with st.status("Agent steps", expanded=True) as status:
            worker.start()
            shown = len(store.get_events(message_id))
            base = shown
            while worker.is_alive() or shown < len(store.get_events(message_id)):
                events = store.get_events(message_id)
                for ev in events[shown:]:
                    st.markdown(stage_title(ev["stage"]))
                shown = len(events)
                if shown > base:
                    bar.progress(min((shown - base) / expected, 0.95),
                                 text=f"{stage_title(events[-1]['stage'])} · {time.time() - t0:.0f}s")
                time.sleep(0.4)
            ok = (store.get_email(message_id) or {}).get("status") == "done"
            status.update(label="Agent steps · complete" if ok else "Investigation failed",
                          state="complete" if ok else "error", expanded=False)
        bar.empty()
    if ok:
        st.success(f"Report ready in {time.time() - t0:.1f}s", icon=":material/check_circle:")


@st.dialog("Threat report", width="large", on_dismiss=_close_report, icon=":material/shield:")
def report_dialog(message_id: str) -> None:
    if st.session_state.get("dialog_started") != message_id:
        st.session_state["dialog_started"] = message_id
        _run_with_progress(message_id)
    render_report(message_id, key="dlg", in_dialog=True)
    if st.button("Close", icon=":material/close:", key="dlg-close"):
        _close_report()
        st.rerun()
