"""REST API pusher for WH6 trading data.

Sends scan results to a configurable REST endpoint via HTTP POST.
"""
import json
import time
import configparser
from pathlib import Path
from dataclasses import asdict
from datetime import datetime
from typing import Optional
import urllib.request
import urllib.error

from .models import WHScanResult


CONFIG_PATH = Path(__file__).parent.parent / "pusher.conf"


def _load_config() -> configparser.ConfigParser:
    cfg = configparser.ConfigParser()
    if CONFIG_PATH.exists():
        cfg.read(CONFIG_PATH, encoding="utf-8")
    return cfg


def _save_config(url: str, interval: int, enabled: bool = True):
    cfg = configparser.ConfigParser()
    cfg["push"] = {
        "url": url,
        "interval": str(interval),
        "enabled": "1" if enabled else "0",
    }
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        cfg.write(f)


def _serialize_result(result: WHScanResult) -> dict:
    """Convert WHScanResult to a JSON-serializable dict."""
    def _clean(obj):
        if isinstance(obj, dict):
            return {k: _clean(v) for k, v in obj.items() if v is not None}
        if isinstance(obj, list):
            return [_clean(i) for i in obj]
        if hasattr(obj, "__dataclass_fields__"):
            return _clean(asdict(obj))
        return obj

    data = asdict(result)
    # Remove raw_strings from payload to keep it lean
    data["raw_strings"] = None
    return _clean(data)


class Pusher:
    """Pushes WH6 scan results to a REST endpoint."""

    def __init__(
        self,
        url: str,
        timeout: float = 10.0,
        max_retries: int = 3,
        retry_delay: float = 2.0,
    ):
        self.url = url
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self._session_id: Optional[str] = None
        self._last_push: Optional[datetime] = None
        self._last_error: Optional[str] = None
        self._push_count: int = 0

    def push(self, result: WHScanResult) -> bool:
        """POST scan result to REST endpoint. Returns True on success."""
        payload = _serialize_result(result)

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "WH6Reader/1.0",
        }
        if self._session_id:
            headers["X-Session-ID"] = self._session_id

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        for attempt in range(1, self.max_retries + 1):
            try:
                req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    resp_body = resp.read().decode("utf-8", errors="replace")
                    self._session_id = resp.headers.get("X-Session-ID") or self._session_id
                    self._last_push = datetime.now()
                    self._last_error = None
                    self._push_count += 1
                    return True

            except urllib.error.HTTPError as e:
                self._last_error = f"HTTP {e.code}: {e.reason}"
            except urllib.error.URLError as e:
                self._last_error = f"连接失败: {e.reason}"
            except Exception as e:
                self._last_error = str(e)

            if attempt < self.max_retries:
                time.sleep(self.retry_delay)

        return False

    def status(self) -> dict:
        return {
            "url": self.url,
            "last_push": self._last_push.isoformat() if self._last_push else None,
            "last_error": self._last_error,
            "push_count": self._push_count,
        }


# ---- Convenience functions ----

def configure(url: str, interval: int = 5) -> Pusher:
    """Configure push URL and return a Pusher instance."""
    _save_config(url, interval)
    return Pusher(url)


def from_config() -> Optional[Pusher]:
    """Load push configuration and return a Pusher instance, or None if not configured."""
    cfg = _load_config()
    if not cfg.has_section("push"):
        return None
    url = cfg.get("push", "url", fallback="")
    if not url:
        return None
    interval = cfg.getint("push", "interval", fallback=5)
    return Pusher(url)


def disable():
    """Disable push by clearing the config."""
    _save_config("", 5, enabled=False)
