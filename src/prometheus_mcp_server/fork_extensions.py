"""Fork extensions: secret files, failover URLs and output sanitization.

Kept in a separate module so upstream merges touch as little shared code as possible.
"""

import ipaddress
import os
import re
from pathlib import Path
from typing import Any, List, Optional

TRUE_VALUES = ("true", "1", "yes")


def env_or_file(name: str, default: str = "") -> str:
    """Return ``$NAME``, or the stripped content of the file named by ``$NAME_FILE``."""
    value = os.environ.get(name, "")
    if value:
        return value
    path = os.environ.get(f"{name}_FILE", "")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    return default


def split_urls(value: str) -> List[str]:
    """Split a comma-separated ``PROMETHEUS_URL`` into the primary URL and fallbacks."""
    return [url.strip() for url in value.split(",") if url.strip()]


def is_retryable(response_status: Optional[int]) -> bool:
    """A server should be skipped on connection errors and 5xx answers, not on 4xx."""
    return response_status is None or response_status >= 500


_DEFAULT_INTERNAL = "server,lan,local,localdomain,home,internal,intra,corp"
_DEFAULT_PUBLIC = (
    "com,net,org,io,dev,app,cloud,info,biz,me,ch,li,de,fr,it,at,eu,uk,us,ca,nl,be,"
    "es,pt,se,no,dk,fi,pl,cz,swiss,family,online,site,tech,xyz"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]+")
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s\"'<>]+", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:.])\[?([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})\]?(?::\d{1,5})?(?![\w:])")
_TOKEN = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/_=-]{24,}(?![\w+/=-])")


class Sanitizer:
    """Mask identifying or secret-looking data in strings returned to the model.

    Pattern based: it reduces exposure but cannot guarantee that nothing sensitive remains.
    Internal domains are shortened to their first label, other domains with a listed
    public TLD are masked, and addresses, URLs, e-mails, UUIDs and token-like strings
    are replaced by placeholders. Metric names (lowercase words joined by underscores)
    are left intact.
    """

    def __init__(self, internal_suffixes: str = _DEFAULT_INTERNAL, public_tlds: str = _DEFAULT_PUBLIC):
        internal = "|".join(re.escape(s.strip().lower()) for s in internal_suffixes.split(",") if s.strip())
        public = "|".join(re.escape(s.strip().lower()) for s in public_tlds.split(",") if s.strip())
        self._internal = re.compile(
            rf"\b([a-z0-9][a-z0-9-]*)(?:\.[a-z0-9-]+)*\.(?:{internal})\b(?::\d{{1,5}})?", re.I
        ) if internal else None
        self._public = re.compile(
            rf"\b(?:[a-z0-9-]+\.)+(?:{public})\b(?::\d{{1,5}})?", re.I
        ) if public else None

    @staticmethod
    def _address(match: re.Match) -> str:
        try:
            ipaddress.ip_address(match.group(1))
        except ValueError:
            return match.group(0)
        return "<ip>"

    @staticmethod
    def _token(match: re.Match) -> str:
        text = match.group(0)
        digits = sum(c.isdigit() for c in text)
        letters = sum(c.isalpha() for c in text)
        metric_like = re.fullmatch(r"[a-z0-9_:]+", text) is not None and "_" in text
        if digits >= 4 and letters >= 4 and not metric_like:
            return "<redacted>"
        return text

    def text(self, value: str) -> str:
        value = _CONTROL.sub(" ", value)
        value = _URL.sub("<url>", value)
        value = _EMAIL.sub("<email>", value)
        value = _UUID.sub("<redacted>", value)
        value = _IPV4.sub(self._address, value)
        value = _IPV6.sub(self._address, value)
        if self._internal:
            value = self._internal.sub(r"\1", value)
        if self._public:
            value = self._public.sub("<domain>", value)
        return _TOKEN.sub(self._token, value)

    def __call__(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self(item) for item in value]
        if isinstance(value, dict):
            return {key: self(item) for key, item in value.items()}
        return value


def sanitizer_from_env() -> Optional[Sanitizer]:
    if os.environ.get("PROMETHEUS_SANITIZE_OUTPUT", "False").lower() not in TRUE_VALUES:
        return None
    return Sanitizer(
        os.environ.get("PROMETHEUS_SANITIZE_INTERNAL_DOMAINS", _DEFAULT_INTERNAL),
        os.environ.get("PROMETHEUS_SANITIZE_PUBLIC_TLDS", _DEFAULT_PUBLIC),
    )
