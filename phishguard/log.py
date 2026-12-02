"""Structured logging (never logs secrets or full email bodies)."""
import json
import logging
import sys

_CONFIGURED = False


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {"t": self.formatTime(record, "%H:%M:%S"), "lvl": record.levelname, "mod": record.name,
                "msg": record.getMessage()}
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info).splitlines()[-1]
        return json.dumps(data, ensure_ascii=False)


def get_logger(name: str) -> logging.Logger:
    global _CONFIGURED
    if not _CONFIGURED:
        h = logging.StreamHandler(sys.stderr)
        h.setFormatter(_JsonFormatter())
        root = logging.getLogger("phishguard")
        root.addHandler(h)
        root.setLevel(logging.INFO)
        root.propagate = False
        for noisy in ("httpx", "urllib3", "whois", "transformers"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
        _CONFIGURED = True
    return logging.getLogger(f"phishguard.{name}")
