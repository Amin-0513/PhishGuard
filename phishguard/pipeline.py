"""End-to-end analysis of one email: stage-1 models -> (optional) agent investigation -> stored verdict."""
from __future__ import annotations

import time

from . import risk as risk_mod
from . import stage1, store
from .agents import graph
from .config import load
from .log import get_logger
from .schemas import FinalVerdict, ParsedEmail

log = get_logger("pipeline")


def analyse(email: ParsedEmail, force_deep: bool = False, on_done=None) -> FinalVerdict | None:
    mid = email.message_id
    t0 = time.perf_counter()
    store.upsert_email(mid, subject=email.subject[:500], sender=email.sender[:300], source=email.source,
                       status="stage1", parsed_json=email.model_dump(), error=None)
    store.add_event(mid, "received", {"source": email.source})
    try:
        ml = stage1.run(email)
        store.upsert_email(mid, stage1_json=ml.model_dump(), spam_prob=ml.spam_prob, max_phish=ml.max_phish_prob,
                           n_links=len(ml.links))
        store.add_event(mid, "stage1", {"spam_prob": ml.spam_prob, "max_phish_prob": ml.max_phish_prob,
                                        "links": len(ml.links), "header_flags": ml.header.flags,
                                        **ml.timings_ms})
        deep = (force_deep or stage1.needs_investigation(ml)) and load()["agents"].get("run_when") != "never"
        if deep:
            store.upsert_email(mid, status="investigating")
            verdict = graph.investigate(email, ml)
        else:
            r = risk_mod.compute(ml)
            store.add_event(mid, "risk_assessment", r.model_dump())
            verdict = graph.build_verdict(ml, r.model_dump(), [], {}, None, None, ["stage1_models"], False)
        verdict.timings_ms.update(ml.timings_ms)
        verdict.timings_ms["total_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        store.upsert_email(mid, status="done", verdict_json=verdict.model_dump(), label=verdict.classification,
                           risk_score=verdict.risk_score, severity=verdict.severity)
        store.add_event(mid, "done", {"label": verdict.classification, "risk": verdict.risk_score,
                                      "total_ms": verdict.timings_ms["total_ms"]})
        log.info(f"analysed {mid[:40]} -> {verdict.classification} ({verdict.risk_score})")
        if on_done:
            on_done(email, verdict)
        return verdict
    except Exception as e:  # noqa: BLE001 - keep the worker alive; surface error in UI
        log.exception(f"analysis failed for {mid[:40]}")
        store.upsert_email(mid, status="error", error=f"{type(e).__name__}: {e}"[:500])
        store.add_event(mid, "error", {"error": f"{type(e).__name__}: {e}"[:500]})
        return None
