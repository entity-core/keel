# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import itertools
import json
import warnings
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keel.api import create_app
from keel.bootstrap import bootstrap
from keel.config import Settings
from keel.service import Service
from keel.storage import UnsignedWarning

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "founding-decision.yaml"
_keys = itertools.count()


class Keel:
    """Test harness: a bootstrapped Keel root, an HTTP client and the first tokens."""

    def __init__(self, root: Path, founding: bytes):
        warnings.simplefilter("ignore", UnsignedWarning)
        self.settings = Settings(root=root, development=True)
        self.result = bootstrap(Service(self.settings), founding)
        self.app = create_app(self.settings)
        self.service: Service = self.app.state.service
        self.client = TestClient(self.app)
        self.a = self.result["tokens"]["act_founder_a"]["token"]
        b = self.result["tokens"].get("act_founder_b")
        self.b = b["token"] if b else None
        self.agent = None
        if self.b:
            r = self.post("/v1/credentials", self.b, {"principal": "agt_research_a", "runtime": "laptop-a"})
            assert r.status_code == 200, r.text
            self.agent = r.json()["credential"]["token"]

    @staticmethod
    def h(token: str, key: str | None = None) -> dict:
        return {"Authorization": f"Bearer {token}", "Idempotency-Key": key or f"test-{next(_keys)}"}

    def post(self, path, token, body, key=None):
        return self.client.post(path, json=body, headers=self.h(token, key))

    def put(self, path, token, body, key=None):
        return self.client.put(path, json=body, headers=self.h(token, key))

    def get(self, path, token, **params):
        return self.client.get(path, params=params, headers=self.h(token))

    def delete(self, path, token, key=None):
        return self.client.delete(path, headers=self.h(token, key))

    def audit_records(self) -> list[dict]:
        return list(self.service.store.audit.records())

    def events(self) -> list[dict]:
        return list(self.service.store.events.records())

    # ---- common flows
    def accepted_knowledge(self, content: str, collection: str = "col_product", title: str = "note") -> dict:
        r = self.post("/v1/knowledge", self.a, {"collection": collection, "content": content, "title": title})
        assert r.status_code == 200, r.text
        ko_ref, pr_ref = r.json()["refs"]
        pr = self.proposal(pr_ref)
        r = self.post("/v1/accept", self.b, {"target_ref": pr_ref, "target_revision": pr["proposed_revision"],
                                             "outcome": "accepted"})
        assert r.status_code == 200, r.text
        return self.get(f"/v1/items/{ko_ref.rsplit('/', 1)[1]}", self.a).json()

    def proposal(self, pr_ref: str) -> dict:
        for p in self.get("/v1/proposals", self.a).json()["proposals"]:
            if p["ref"] == pr_ref:
                return p
        raise AssertionError(f"proposal {pr_ref} not listed")

    def change_system(self, target: str, content, token=None, acceptor=None) -> dict:
        r = self.post("/v1/propose", token or self.a, {"target_ref": target, "content": content,
                                                       "rationale": "test change"})
        assert r.status_code == 200, r.text
        pr_ref = r.json()["refs"][0]
        pr = self.proposal(pr_ref)
        return self.post("/v1/accept", acceptor or self.b, {"target_ref": pr_ref,
                                                            "target_revision": pr["proposed_revision"],
                                                            "outcome": "accepted"})


@pytest.fixture(autouse=True)
def development_env(monkeypatch):
    monkeypatch.setenv("KEEL_DEVELOPMENT", "1")


@pytest.fixture
def keel(tmp_path) -> Keel:
    return Keel(tmp_path / "keel", EXAMPLE.read_bytes())


@pytest.fixture
def founding_bytes() -> bytes:
    return EXAMPLE.read_bytes()


def dumps(x) -> str:
    return json.dumps(x, indent=1)
