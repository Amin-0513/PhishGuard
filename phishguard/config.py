"""Load config.yaml + .env into a single validated settings object.

Secrets are never stored in config.yaml: keys ending in ``_env`` name an environment
variable (loaded from .env) and are resolved with :func:`secret`.
"""
from __future__ import annotations

import os
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = Path(os.getenv("PHISHGUARD_CONFIG", ROOT / "config.yaml"))


class Settings(dict):
    """dict with attribute access (cfg.llm.supervisor_model) and path helpers."""

    def __getattr__(self, item: str) -> Any:
        try:
            v = self[item]
        except KeyError as e:
            raise AttributeError(item) from e
        return Settings(v) if isinstance(v, dict) and not isinstance(v, Settings) else v

    def path(self, rel: str) -> Path:
        p = Path(rel)
        return p if p.is_absolute() else ROOT / p


def _expand(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _expand(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand(v) for v in obj]
    if isinstance(obj, str):
        return os.path.expandvars(obj)
    return obj


@lru_cache(maxsize=1)
def load() -> Settings:
    load_dotenv(ROOT / ".env", override=False)
    with open(CONFIG_PATH, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    cfg = Settings(_expand(raw))
    for section in ("llm", "email", "models", "thresholds", "agents", "tools", "risk", "storage"):
        if section not in cfg:
            raise ValueError(f"config.yaml is missing the '{section}' section")
    for d in (cfg["storage"]["reports_dir"], Path(cfg["storage"]["db_path"]).parent):
        cfg.path(str(d)).mkdir(parents=True, exist_ok=True)
    return cfg


def secret(env_name: str | None) -> str | None:
    """Return the value of an environment variable named in config (never log it)."""
    load()
    if not env_name:
        return None
    v = os.getenv(env_name, "").strip()
    return v or None


def check() -> dict[str, bool]:
    cfg = load()
    return {
        "GROQ_API_KEY": bool(secret(cfg["llm"]["api_key_env"])),
        "EMAIL_USER": bool(secret(cfg["email"]["user_env"])),
        "EMAIL_APP_PASSWORD": bool(secret(cfg["email"]["password_env"])),
        "GOOGLE_SAFE_BROWSING_KEY (optional)": bool(secret(cfg["tools"]["safe_browsing"]["api_key_env"])),
    }


if __name__ == "__main__" and "--check" in sys.argv:
    print(f"config: {CONFIG_PATH}")
    for k, ok in check().items():
        print(f"  {k:<38} {'set' if ok else 'MISSING'}")
