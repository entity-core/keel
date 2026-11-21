# SPDX-License-Identifier: Apache-2.0
"""Small shared helpers: ids, refs, hashing, canonical JSON, time, errors."""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timezone
from typing import Any

import rfc8785

ZONES = ("originals", "events", "knowledge", "derived", "system")


class KeelError(Exception):
    """An error that maps onto the RA §5.7 error envelope."""

    def __init__(self, status: int, error: str, reason_code: str | None = None, **extra: Any):
        super().__init__(error)
        self.status = status
        self.error = error
        self.reason_code = reason_code or error
        self.extra = extra


def new_id(prefix: str) -> str:
    """Opaque id, generated once (RA §3.3). 80 random bits."""
    return f"{prefix}_{secrets.token_hex(10)}"


def ref(zone: str, ident: str) -> str:
    return f"keel://{zone}/{ident}"


_REF = re.compile(r"^keel://(originals|events|knowledge|derived|system)/(.+)$")


def parse_ref(value: str) -> tuple[str, str]:
    """Return (zone, id). A bare id is resolved by its prefix."""
    m = _REF.match(value)
    if m:
        return m.group(1), m.group(2)
    prefix_zone = {"or": "originals", "ko": "knowledge", "pr": "knowledge", "ev": "events"}
    zone = prefix_zone.get(value.split("_", 1)[0])
    if zone is None or not re.fullmatch(r"[a-z]+_[A-Za-z0-9_\-]+", value):
        raise KeelError(400, "invalid_ref")
    return zone, value


def canonical_json(value: Any) -> bytes:
    """RFC 8785 (JCS) canonical form."""
    return rfc8785.dumps(value)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_blob_sha(data: bytes) -> str:
    """Git blob SHA-1 of the given bytes (same as `git hash-object`)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def to_utc(value: str | None) -> str | None:
    """Normalise an ISO-8601 timestamp with offset to UTC; None stays None."""
    if value is None:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise KeelError(400, "invalid_timestamp") from exc
    if dt.tzinfo is None:
        raise KeelError(400, "timestamp_needs_offset")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def split_frontmatter(text: str) -> tuple[dict, str]:
    """Split `---\\n<yaml>\\n---\\n<body>`; returns ({}, text) without frontmatter."""
    import yaml

    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---\n", 4)
    if end < 0:
        return {}, text
    meta = yaml.safe_load(text[4:end]) or {}
    if not isinstance(meta, dict):
        raise KeelError(400, "invalid_frontmatter")
    return meta, text[end + 5:]


def join_frontmatter(meta: dict, body: str) -> str:
    import yaml

    return "---\n" + yaml.safe_dump(meta, sort_keys=False, allow_unicode=True) + "---\n" + body
