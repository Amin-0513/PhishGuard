"""Real-time Gmail monitor (IMAP IDLE or polling) feeding the analysis pipeline.

Run standalone:   python -m phishguard.worker
Or embedded:      started automatically by the Streamlit app (app.py) in a background thread.
"""
from __future__ import annotations

import concurrent.futures as cf
import threading
import time
from datetime import date

from imap_tools import AND, MailBox, MailboxLoginError

from . import pipeline, store
from .config import load, secret
from .ingest.parser import parse_bytes
from .log import get_logger
from .ml import models
from .schemas import FinalVerdict, ParsedEmail

log = get_logger("worker")


def start_date() -> date:
    """Oldest email date to analyse. 'today' = the day PhishGuard was first started; it is saved to
    data/start_date.txt so it stays fixed after midnight (earlier emails never disappear from the inbox)."""
    raw = str(load()["email"].get("start_date", "today")).strip().lower()
    if raw not in ("", "today", "none"):
        return date.fromisoformat(raw)
    from pathlib import Path

    f = Path(load()["storage"]["db_path"]).parent / "start_date.txt"
    try:
        return date.fromisoformat(f.read_text().strip())
    except (OSError, ValueError):
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(date.today().isoformat())
        return date.today()


def credentials() -> tuple[str | None, str | None]:
    e = load()["email"]
    pw = secret(e["password_env"])
    return secret(e["user_env"]), pw.replace(" ", "") if pw else None


def quarantine_message(message_id: str) -> tuple[bool, str]:
    """Move one email (found by its Message-ID header) to the quarantine folder. User-initiated from the UI."""
    from imap_tools import H

    cfg = load()
    e, folder = cfg["email"], cfg.get("actions", {}).get("quarantine_folder", "PhishGuard-Quarantine")
    user, pw = credentials()
    if not user or not pw:
        return False, "Gmail is not connected (EMAIL_USER / EMAIL_APP_PASSWORD missing)."
    masked = user[:3] + "***@" + user.split("@")[-1]
    try:
        with MailBox(e["imap_host"], e["imap_port"]).login(user, pw, e["folder"]) as mb:
            crit = AND(header=[H("Message-ID", message_id)])
            uids, where = list(mb.uids(crit)), e["folder"]
            if not uids:  # archived mail is no longer in INBOX but can still be quarantined
                mb.folder.set("[Gmail]/All Mail")
                uids, where = list(mb.uids(crit)), "All Mail"
            if not uids:
                return False, (f"This email isn't in the connected Gmail account ({masked}). It was deleted, or it "
                               f"was analysed while a different account was connected.")
            if not mb.folder.exists(folder):
                mb.folder.create(folder)
            mb.move(uids, folder)
        store.add_event(message_id, "action:quarantined", {"folder": folder, "from": where, "by": "user"})
        return True, f"Moved from {where} to '{folder}'."
    except Exception as ex:  # noqa: BLE001
        store.add_event(message_id, "action:failed", {"error": str(ex)[:200]})
        return False, f"Could not quarantine: {type(ex).__name__}"


def is_quarantined(message_id: str) -> bool:
    return any(ev["stage"] == "action:quarantined" for ev in store.get_events(message_id))


class InboxMonitor(threading.Thread):
    def __init__(self) -> None:
        super().__init__(daemon=True, name="phishguard-inbox")
        self.cfg = load()
        self.stop_event = threading.Event()
        self.pool = cf.ThreadPoolExecutor(self.cfg["agents"].get("max_concurrent_investigations", 2))
        self.uids: dict[str, str] = {}

    # ------------------------------------------------------------ actions
    def _quarantine(self, email: ParsedEmail, verdict: FinalVerdict) -> None:
        a = self.cfg.get("actions", {})
        order = ["Low", "Medium", "High", "Critical"]
        if not a.get("enabled") or order.index(verdict.severity) < order.index(a.get("at_severity", "Critical")):
            return
        uid = self.uids.get(email.message_id)
        if not uid:
            return
        user, pw = credentials()
        e = self.cfg["email"]
        try:
            with MailBox(e["imap_host"], e["imap_port"]).login(user, pw, e["folder"]) as mb:
                if not mb.folder.exists(a["quarantine_folder"]):
                    mb.folder.create(a["quarantine_folder"])
                mb.move(uid, a["quarantine_folder"])
            store.add_event(email.message_id, "action:quarantined", {"folder": a["quarantine_folder"]})
        except Exception as ex:  # noqa: BLE001
            store.add_event(email.message_id, "action:failed", {"error": str(ex)[:200]})

    def _submit(self, msg) -> None:
        try:
            parsed = parse_bytes(msg.obj.as_bytes(), source="imap")
        except Exception:  # noqa: BLE001
            log.exception("could not parse message")
            return
        if store.email_exists(parsed.message_id):
            return
        self.uids[parsed.message_id] = msg.uid
        store.upsert_email(parsed.message_id, subject=parsed.subject[:500], sender=parsed.sender[:300],
                           source="imap", status="queued")
        self.pool.submit(pipeline.analyse, parsed, False, self._quarantine)

    # ------------------------------------------------------------ main loop
    def run(self) -> None:
        user, pw = credentials()
        if not user or not pw:
            store.set_worker_status("disabled", "EMAIL_USER / EMAIL_APP_PASSWORD not set in .env")
            return
        e = self.cfg["email"]
        since = start_date()
        store.set_worker_status("starting", f"loading models · only mail from {since:%d %b %Y}")
        models.warmup()
        backoff = 5
        first = True
        done_uids: set[str] = set()  # Gmail UIDs already handled. Tracking UIDs (not the UNSEEN flag) means
        #                              self-sent mail and mail already opened in Gmail are still analysed.
        while not self.stop_event.is_set():
            try:
                store.set_worker_status("connecting", f"{e['imap_host']} as {user}")
                with MailBox(e["imap_host"], e["imap_port"]).login(user, pw, e["folder"]) as mb:
                    backoff = 5
                    if first:
                        uids = list(mb.uids(AND(date_gte=since)))
                        n = int(e.get("backfill_last_n", 0) or 0)
                        done_uids.update(uids[:-n] if n else uids)  # today's mail beyond the newest N is skipped
                        first = False
                    while not self.stop_event.is_set():
                        new = [u for u in mb.uids(AND(date_gte=since)) if u not in done_uids]
                        if new:
                            for msg in mb.fetch(AND(uid=new[-50:]), mark_seen=e.get("mark_as_read", False),
                                                bulk=True):
                                self._submit(msg)
                            done_uids.update(new)
                        if e.get("mode", "idle") == "idle":
                            store.set_worker_status("watching", f"IDLE on {e['folder']} · mail from {since:%d %b}")
                            mb.idle.wait(timeout=60)
                        else:
                            store.set_worker_status("watching", f"polling every {e['poll_interval_sec']}s")
                            self.stop_event.wait(e.get("poll_interval_sec", 30))
            except MailboxLoginError:
                store.set_worker_status("error", "Gmail login failed - check EMAIL_USER / EMAIL_APP_PASSWORD "
                                                 "(must be a 16-char App Password) and that IMAP is enabled")
                self.stop_event.wait(300)
            except Exception as ex:  # noqa: BLE001 - network drops are normal; reconnect
                store.set_worker_status("reconnecting", f"{type(ex).__name__}: {str(ex)[:150]}")
                log.warning(f"IMAP error, reconnecting in {backoff}s: {ex}")
                self.stop_event.wait(backoff)
                backoff = min(backoff * 2, 300)
        store.set_worker_status("stopped")


def main() -> None:
    m = InboxMonitor()
    m.start()
    try:
        while m.is_alive():
            time.sleep(1)
    except KeyboardInterrupt:
        m.stop_event.set()


if __name__ == "__main__":
    main()
