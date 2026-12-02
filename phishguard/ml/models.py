"""Lazy, thread-safe loaders for the two trained models.

* Spam model: sklearn Pipeline (TF-IDF + calibrated Linear SVM) on ``preprocess.clean_text(body)``.
* Phishing-link model: DistilBERT sequence classifier on the pair ``(url, page_text)`` produced by
  ``preprocess.prepare(url, html)``. With no page HTML the model still scores the URL alone.
"""
from __future__ import annotations

import importlib.util
import threading
from functools import lru_cache
from types import ModuleType

import joblib

from ..config import load
from ..log import get_logger

log = get_logger("ml")
_LOCK = threading.Lock()


def _load_module(name: str, path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


@lru_cache(maxsize=1)
def _spam():
    cfg = load()
    base = cfg.path(cfg["models"]["spam"]["path"])
    pre = _load_module("phishguard_spam_preprocess", base / "preprocess.py")
    model = joblib.load(base / cfg["models"]["spam"]["file"])
    log.info("spam model loaded")
    return model, pre


@lru_cache(maxsize=1)
def _phish():
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    from transformers.utils import logging as hf_logging

    hf_logging.set_verbosity_error()
    hf_logging.disable_progress_bar()
    cfg = load()
    mcfg = cfg["models"]
    path = cfg.path(mcfg["phish"]["path"])
    pre = _load_module("phishguard_phish_preprocess", cfg.path(mcfg["phish"]["preprocess"]))
    dev = mcfg.get("device", "auto")
    device = ("cuda" if torch.cuda.is_available() else "cpu") if dev == "auto" else dev
    tok = AutoTokenizer.from_pretrained(str(path))
    model = AutoModelForSequenceClassification.from_pretrained(str(path)).to(device).eval()
    log.info(f"phishing-link model loaded on {device}")
    return tok, model, pre, device


def spam_prob(text: str) -> float:
    with _LOCK:
        model, pre = _spam()
    return float(model.predict_proba([pre.clean_text(text or "")])[0][1])


def phish_probs(items: list[tuple[str, str]]) -> list[float]:
    """Score (url, html) pairs. html may be '' (URL-only scoring)."""
    if not items:
        return []
    import torch

    with _LOCK:
        tok, model, pre, device = _phish()
    max_len = int(load()["models"]["phish"].get("max_len", 256))
    rows = [pre.prepare(u, h) for u, h in items]
    out: list[float] = []
    for i in range(0, len(rows), 16):
        batch = rows[i:i + 16]
        enc = tok([r["url"] for r in batch], [r["text"] for r in batch], truncation=True, max_length=max_len,
                  padding=True, return_tensors="pt").to(device)
        with torch.no_grad():
            probs = torch.softmax(model(**enc).logits, dim=-1)[:, 1]
        out.extend(float(p) for p in probs.cpu())
    return out


def warmup() -> None:
    spam_prob("hello")
    phish_probs([("https://example.com", "")])
