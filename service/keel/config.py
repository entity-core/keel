# SPDX-License-Identifier: Apache-2.0
"""Configuration from environment variables (see deploy/keel.env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    root: Path
    signing_key: Path | None = None          # SSH private key used to sign commits and chain heads
    development: bool = False                 # explicit opt-out; never infer from loopback
    bind_host: str = "127.0.0.1"
    port: int = 8443
    tls_cert: Path | None = None
    tls_key: Path | None = None
    max_body_bytes: int = 25 * 1024 * 1024
    rate_limit_per_minute: int = 600
    auth_failure_incident_threshold: int = 10  # failures per 5 minutes that raise an incident candidate
    # Phase A rollback build (design §16 step 7, C30): False keeps the Phase A schema and trust derivation but
    # refuses delegated accept (today's governance_requires_human error) and delegation create/confirm/renew.
    delegated_execution: bool = True

    @classmethod
    def from_env(cls, **overrides) -> "Settings":
        env = os.environ
        root = overrides.pop("root", None) or env.get("KEEL_ROOT")
        if not root:
            raise SystemExit("KEEL_ROOT is not set")

        def path(name: str) -> Path | None:
            value = env.get(name)
            return Path(value) if value else None

        values = dict(
            root=Path(root),
            signing_key=path("KEEL_SIGNING_KEY"),
            development=env.get("KEEL_DEVELOPMENT") == "1",
            bind_host=env.get("KEEL_BIND_HOST", "127.0.0.1"),
            port=int(env.get("KEEL_PORT", "8443")),
            tls_cert=path("KEEL_TLS_CERT"),
            tls_key=path("KEEL_TLS_KEY"),
            max_body_bytes=int(env.get("KEEL_MAX_BODY_BYTES", str(25 * 1024 * 1024))),
            rate_limit_per_minute=int(env.get("KEEL_RATE_LIMIT_PER_MINUTE", "600")),
            delegated_execution=env.get("KEEL_DELEGATED_EXECUTION", "1") != "0",
        )
        values.update(overrides)
        return cls(**values)
