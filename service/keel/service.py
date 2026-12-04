# SPDX-License-Identifier: Apache-2.0
"""Keel contract service core: authorization, writes with receipts, retrieval, governance (RA §4–§5).

HTTP (api.py), the CLI and the checks are thin layers over this module.
"""
from __future__ import annotations

import base64
import json
import secrets as pysecrets
import time
from functools import wraps
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import yaml

from .validation import (RESERVED_LABEL_KEYS, refuse_reserved_client_fields, refuse_reserved_top_level,
                         validate_request)
from .config import Settings
from .delegations import Authorization, DelegationsMixin
from .policy import (agent_authority_changes, delegation_scopes, impact_lowering, ko_object_revision,
                     proposal_object_revision)
from .model import (DECISION_RIGHT_KINDS, GRANT_OPERATIONS, SYSTEM_DIRS, TEXT_FILES, Grant, SystemModel,
                    grant_from_dict, system_path)
from .search import bm25, excerpt
from .storage import Store
from .util import (safe_yaml, KeelError, canonical_json, git_blob_sha, join_frontmatter, new_id, parse_ref, ref,
                   sha256_hex, split_frontmatter, to_utc, utc_now)

KEEL_VERSION = "0.1.0"
API_VERSIONS = ["v1-draft"]
EXPORT_FORMAT_VERSION = 1

SERVER_CONTROLLED = ("status", "revision", "authority")
GOVERNANCE_EVENT_TYPES = {
    "item_accepted", "item_rejected", "item_deferred", "item_conflicted", "grant_issued", "grant_revoked",
    "access_changed", "agent_definition_updated", "integration_definition_changed", "authority_transferred",
    "intake_package_imported", "export_produced", "restore_rehearsed", "grounding_check_run", "incident_recorded",
    "erasure_recorded", "decision_approved", "decision_rejected", "approval_granted", "approval_denied",
    "item_received", "decision_proposed", "state_reverted", "policy_updated",
    # Phase A (design §9.1): reserved from clients
    "delegation_created", "delegation_confirmed", "delegation_renewed", "delegation_state_changed",
    "delegation_ended", "delegation_applied", "delegation_fallback", "automation_summary_produced",
    "automation_burst_detected",
}
OUTCOMES = {"accepted": "item_accepted", "rejected": "item_rejected", "deferred": "item_deferred",
            "conflicted": "item_conflicted"}
TEXT_TYPES = ("text/", "application/json", "application/yaml", "application/x-yaml")
# One status vocabulary for proposals and knowledge (spec §20.2; acceptance outcomes §17.6). The service
# produces proposed, accepted, rejected, deferred and conflicted; the spec's reviewed, superseded, stale and
# disputed are vocabulary it does not produce yet. Proposals stored by earlier versions say "open"; responses
# and filters read that as "proposed" without rewriting history.
PROPOSED = "proposed"
UNDECIDED = (PROPOSED, "open", "deferred")
KNOWLEDGE_PROPOSALS = ("knowledge_new", "knowledge_revision")
# Bounds on the work retrieval adds for proposals while it holds the write lock (security review S1).
PROPOSAL_INDEX_CHARS = 20_000      # title + summary + body characters of one proposal that are indexed
RETRIEVE_PROPOSAL_CAP = 200        # visible proposals considered per retrieval, newest first


def public_status(state: str | None) -> str | None:
    return PROPOSED if state == "open" else state


def _proposal_header(data: bytes, ident: str | None = None) -> tuple[dict, int] | None:
    """Frontmatter of a stored proposal and the offset of its body, without decoding the body.

    None means the file is damaged: no `---` framing, unreadable YAML, or no string `id` (matching the file
    name) and `state`. Every read path treats a damaged proposal the same way: not listed, not retrieved, 404
    on get, and reported by the storage integrity check (`damaged_proposals`).
    """
    if not data.startswith(b"---\n"):
        return None
    end = data.find(b"\n---\n", 4)
    if end < 0:
        return None
    try:
        meta = safe_yaml(data[4:end].decode())
    except (KeelError, UnicodeDecodeError):
        return None
    if not isinstance(meta, dict) or not isinstance(meta.get("id"), str) or not isinstance(meta.get("state"), str):
        return None
    if ident is not None and meta["id"] != ident:
        return None
    return meta, end + 5


FUNCTIONS = ["contract_service", "intake", "retrieval", "governance", "audit", "integrity_checks", "exports",
             "intake_packages", "enrichment", "channel_agent", "standing_authority"]

# Credential-shaped material that intake quarantines (RA §3.1, §7.1). Deliberately simple.
SECRET_PATTERNS = [
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", rb"\bAKIA[0-9A-Z]{16}\b", rb"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
    rb"\bxox[abpr]-[A-Za-z0-9-]{10,}\b", rb"\bsk-[A-Za-z0-9_\-]{20,}\b", rb"\bkeel_[A-Za-z0-9_\-]{30,}\b",
    rb"(?i)\b(password|passwd|secret|api[_-]?key)\s*[\"']?\s*[:=]\s*\S{8,}",
]


def scan_for_secrets(data: bytes) -> bool:
    import re

    return any(re.search(p, data) for p in SECRET_PATTERNS)


@dataclass
class Principal:
    credential_id: str
    principal_type: str            # human | agent_runtime
    actor_id: str | None = None
    agent_definition: str | None = None
    runtime_id: str | None = None
    expires_at: str | None = None

    @property
    def subject(self) -> str:
        """The grant holder: the human actor or the agent definition."""
        return self.actor_id if self.principal_type == "human" else self.agent_definition

    @property
    def caller_id(self) -> str:
        """Idempotency scope: the human actor or the specific runtime."""
        return self.actor_id if self.principal_type == "human" else self.runtime_id

    def actors(self, role: str) -> list[dict]:
        if self.principal_type == "human":
            return [{"actor_id": self.actor_id, "principal_type": "human", "role": role}]
        return [{"agent_definition": self.agent_definition, "runtime": self.runtime_id,
                 "principal_type": "agent_runtime", "role": role}]


SERVICE_ACTOR = [{"actor_id": "keel_service", "principal_type": "service", "role": "recorder"}]


def coordinated(fn):
    @wraps(fn)
    def run(self, *args, **kwargs):
        with self.store.write_lock():
            return fn(self, *args, **kwargs)
    return run


class Service(DelegationsMixin):
    def __init__(self, settings: Settings):
        self.settings = settings
        self.store = Store(settings)
        self._models: dict[str, SystemModel] = {}
        self._auth_failures: deque[float] = deque(maxlen=settings.auth_failure_incident_threshold)
        self._preauth = {}
        self._redeem_rate = {}
        self._auth_summary_epoch = 0.0
        self._foreign_seen = set()
        self._ref_state = None
        self._rate: dict[str, deque[float]] = defaultdict(deque)
        self._status_cache: tuple[str, dict] | None = None
        self._indexes = None                        # Phase A derived indexes (§9.5)
        self._reference_cache = None
        self._attempts: dict[str, deque[float]] = {}   # in-memory delegated attempt budget (§7.7)

    # ================================================================== state
    @coordinated
    def model(self) -> SystemModel:
        self.guard_repository()
        head = self.store.trusted_head()
        if head not in self._models:
            self._models = {head: SystemModel(self.store.snapshot(head))}
        return self._models[head]

    def guard_repository(self) -> None:
        """A commit the service did not make confers nothing and raises an incident at once (RA §3.1)."""
        if not self.store.repo_exists():
            return
        with self.store.write_lock():
            state = self.store.git("for-each-ref", "--format=%(refname) %(objectname)", "refs/heads", "refs/tags")
            if state == self._ref_state and self.store.branch_head() == self.store.trusted_head():
                return
            self._ref_state = state
            foreign = set(self.store.foreign_commits()) - self._foreign_seen
            foreign |= set(self.store.quarantine_foreign_tip())
            self._foreign_seen.update(foreign)
            foreign = sorted(foreign)
            if foreign:
                aid = self.audit("incident_candidate", None, incident_type="foreign_commit", commits=foreign)
                self.emit("incident_recorded", None, None, incident_type="foreign_commit",
                          audit_refs=[ref("system", f"audit/{aid}")], commits=foreign)

    def bootstrapped(self) -> bool:
        return (self.store.secrets / "bootstrap.done").exists()

    # ================================================================== logs
    def emit(self, event_type: str, p: Principal | None, rid: str | None, *, idem: str | None = None,
             grant_id: str | None = None, sensitivity: str | None = None, collection: str | None = None,
             related: list[str] | tuple = (), source: dict | None = None, source_original_time: str | None = None,
             event_time: str | None = None, role: str = "requester", event_id: str | None = None,
             **details) -> tuple[dict, bytes]:
        now = utc_now()
        ev = {
            "event_id": event_id or new_id("ev"), "event_type": event_type,
            "event_time": to_utc(event_time) or to_utc(source_original_time) or now,
            "recorded_time": now, "source_original_time": source_original_time,
            "source": source or {"source_type": "keel_contract", "source_ref": rid},
            "actors": p.actors(role) if p else SERVICE_ACTOR,
            "sensitivity": sensitivity, "collection": collection, "related_objects": list(related),
            "idempotency_key": ("sha256:" + sha256_hex(idem.encode())) if idem and scan_for_secrets(idem.encode()) else idem, "grant_id": grant_id, "processor": None, "request_id": rid, **details,
        }
        with self.store.write_lock():
            if scan_for_secrets(canonical_json(ev)):
                raise KeelError(422, "refused_by_policy", "credential_material")
            _, line = self.store.events.append(ev, authenticated=True)
        return ev, line

    def audit(self, record_type: str, p: Principal | None, **fields) -> str:
        rec = {"audit_id": new_id("au"), "time": utc_now(), "record_type": record_type,
               "actor_id": p.actor_id if p else None,
               "agent_definition": p.agent_definition if p else None,
               "runtime": p.runtime_id if p else None, **fields}
        with self.store.write_lock():
            if scan_for_secrets(canonical_json(rec)):
                raise KeelError(422, "refused_by_policy", "credential_material")
            self.store.audit.append(rec, authenticated=True)
        return rec["audit_id"]

    def context_receipt(self, p: Principal, rid: str, purpose: str | None, items: list[dict],
                        grants: list[str], transformations: list[str], operation: str) -> str:
        """RA §5.5: recipient, grant, purpose, returned refs with hashes, transformations. No content."""
        return self.audit("context_receipt", p, request_id=rid, operation=operation, purpose=purpose,
                          recipient=p.caller_id, grant_ids=sorted(set(grants)),
                          returned=[dict({"ref": i["ref"], "sha256": i["sha256"]},
                                         **(self.short_label(i) if "kind" in i and "meta" in i else {}))
                                    for i in items],
                          transformations=transformations)

    def incident(self, incident_type: str, p: Principal | None, rid: str | None, **details) -> None:
        aid = self.audit("incident_candidate", p, incident_type=incident_type, request_id=rid, **details)
        self.emit("incident_recorded", None, rid, incident_type=incident_type,
                  audit_refs=[ref("system", f"audit/{aid}")])

    @staticmethod
    def receipt(event: dict, refs: list[str], state: str, readback: str, rid: str) -> dict:
        return {"event_id": event["event_id"], "refs": refs, "state": state, "readback_sha256": readback,
                "request_id": rid}

    # ================================================================== auth
    @coordinated
    def authenticate(self, token: str | None, rid: str, source: str = "local") -> Principal:
        creds = self.store.secret_load("credentials.json", {})
        h = sha256_hex(token.encode()) if token else None
        rec = next((c for c in creds.values() if h and pysecrets.compare_digest(c["hash"], h)), None)
        reason = None
        if rec is None:
            reason = "unrecognized" if token else "missing"
        elif rec.get("revoked_at"):
            reason = "revoked"
        elif rec.get("expires_at") and to_utc(rec["expires_at"]) <= utc_now():
            reason = "expired"
        if reason:
            self._limit_failed_attempt(source, h or "missing")
            self._count_auth_failure(rid)
            raise KeelError(401, "unauthenticated", reason)
        p = Principal(credential_id=rec["id"], principal_type=rec["principal_type"], actor_id=rec.get("actor_id"),
                      agent_definition=rec.get("agent_definition"), runtime_id=rec.get("runtime_id"),
                      expires_at=rec.get("expires_at"))
        m = self.model()
        if p.principal_type == "agent_runtime" and m.agents.get(p.subject, {}).get("state", "active") != "active":
            raise KeelError(401, "unauthenticated", "agent_definition_inactive")
        self._rate_limit(p)
        return p

    def _count_auth_failure(self, rid: str) -> None:
        now = time.monotonic()
        q = self._auth_failures
        q.append(now)
        while q and q[0] < now - 300:
            q.popleft()
        if len(q) == self.settings.auth_failure_incident_threshold and now - self._auth_summary_epoch >= 300:
            self._auth_summary_epoch = now
            self.incident("repeated_authentication_failure", None, rid, failures=len(q), window_seconds=300)

    def _rate_limit(self, p: Principal) -> None:
        now = time.monotonic()
        q = self._rate[p.credential_id]
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= self.settings.rate_limit_per_minute:
            raise KeelError(429, "rate_limited")
        q.append(now)

    # ================================================================== authorization helpers
    def grants_for(self, m: SystemModel, p: Principal, op: str, grant_id: str | None = None,
                   rid: str | None = None) -> list[Grant]:
        if p.principal_type == "agent_runtime" and m.agents.get(p.subject, {}).get("state", "active") != "active":
            return []
        held = m.grants_for(p.subject)
        if grant_id:
            g = m.grants.get(grant_id)
            if g is None or g.actor != p.subject:
                raise KeelError(403, "grant_not_held")
            if g.state == "active" and g.expired():
                self.incident("grant_used_after_expiry", p, rid, grant_id=g.id)
            held = [g]
        return [g for g in held if g.usable() and op in g.operations]

    def covering_grant(self, m: SystemModel, grants: list[Grant], collection: str | None,
                       sensitivity: str | None) -> Grant | None:
        if collection is None:
            return None
        cls = m.collection_class(collection)
        for g in grants:
            if cls in g.data_classes and m.sensitivity_rank(sensitivity) <= m.sensitivity_rank(g.max_sensitivity):
                return g
        return None

    def require_grant(self, m: SystemModel, p: Principal, op: str, collection: str, sensitivity: str,
                      rid: str) -> Grant:
        if collection not in m.collections:
            raise KeelError(400, "unknown_collection")
        if sensitivity not in m.sensitivity_levels:
            raise KeelError(400, "unknown_sensitivity")
        g = self.covering_grant(m, self.grants_for(m, p, op, rid=rid), collection, sensitivity)
        if g is None:
            raise KeelError(403, "outside_grant", f"no_{op}_grant")
        return g

    @staticmethod
    def require_human(p: Principal, operation: str) -> None:
        if p.principal_type != "human":
            raise KeelError(422, "governance_requires_human", f"{operation}_refused_for_agent_runtime")

    @staticmethod
    def require_right(m: SystemModel, p: Principal, kind: str, **scope) -> None:
        if not m.has_right(p.actor_id, kind, **scope):
            raise KeelError(403, "decision_right_missing", f"{kind}_right_required")

    def single_member_governance(self, m: SystemModel) -> bool:
        return len(m.governance_layer) == 1

    # ================================================================== idempotency
    def idempotent(self, p: Principal, endpoint: str, key: str | None, body: bytes,
                   fn: Callable[[], dict], redact: Callable[[dict], dict] | None = None) -> dict:
        """RA §5.4: same key + same body → original receipt; same key + different body → 409."""
        if not key:
            raise KeelError(400, "idempotency_key_required")
        index_key = sha256_hex(f"{p.caller_id}\n{endpoint}\n{key}".encode())
        body_hash = sha256_hex(body)
        if body:
            parsed = json.loads(body)
            validate_request(parsed, endpoint)
            # Item bodies have a separate removable quarantine path. All metadata is refused before persistence.
            screened = {k: v for k, v in parsed.items() if k not in ("item", "package_base64", "enrollment_code")}
            if scan_for_secrets(canonical_json(screened)):
                raise KeelError(422, "refused_by_policy", "credential_material")
        with self.store.write_lock():
            index = self.store.secret_load("idempotency.json", {})
            # Discard ordinary failures left by the first-round implementation.
            entry = index.get(index_key)
            if entry and entry["status"] >= 400 and not (
                entry["status"] == 409 and entry["response"].get("reason_code") == "stale_base_revision"
            ):
                del index[index_key]
                self.store.secret_save("idempotency.json", index)
            if index_key in index:
                entry = index[index_key]
                if entry["body_sha256"] != body_hash:
                    raise KeelError(409, "idempotency_key_reused", "different_body")
                if entry["status"] >= 400:
                    raise KeelError(entry["status"], entry["response"]["error"], entry["response"]["reason_code"],
                                    **{k: v for k, v in entry["response"].items()
                                       if k not in ("error", "reason_code", "request_id")})
                return dict(entry["response"], replayed=True)
            self.store.begin_transaction({"key": index_key, "body_sha256": body_hash, "endpoint": endpoint})
            try:
                response = fn()
                status = 200
                stored = redact(response) if redact else response
            except KeelError as e:
                durable = e.extra.pop("_store", False)
                keep = durable or e.reason_code == "credential_material_quarantined"
                cache = e.status == 409 and e.reason_code == "stale_base_revision"
                if not keep:
                    self.store.recover_transaction()
                    self.reset_derived_caches()
                if not cache:
                    if keep:
                        self.store.finish_transaction()
                    raise
                if not keep:
                    self.store.begin_transaction({"key": index_key, "body_sha256": body_hash, "endpoint": endpoint})
                status = e.status
                stored = {"error": e.error, "reason_code": e.reason_code, **e.extra}
                response = None
                err = e
            except BaseException:
                self.store.recover_transaction()
                self.reset_derived_caches()
                raise
            index[index_key] = {"body_sha256": body_hash, "status": status, "response": stored,
                                "endpoint": endpoint, "time": utc_now()}
            self.store.secret_save("idempotency.json", index)
            self.store.finish_transaction()
            if response is None:
                raise err
            return response

    # ================================================================== status index (derived)
    @coordinated
    def status_index(self) -> dict[str, str]:
        """Status of originals, from the acceptance index rebuilt from acceptance events (RA §3.7, design §9.5)."""
        idx = self.idx()
        head = self.store.events.head()
        if self._status_cache and self._status_cache[0] == head:
            return self._status_cache[1]
        out = idx.status_of_originals()
        self.store.journal_path(self.store.derived / "status-index.json")
        (self.store.derived / "status-index.json").write_bytes(canonical_json(out))
        self._status_cache = (head, out)
        return out

    # ================================================================== items
    def resolve(self, m: SystemModel, target: str) -> dict:
        """Resolve a ref or id into an item description. Raises 404 for unknown."""
        zone, ident = parse_ref(target)
        if zone == "originals":
            meta = self.store.original_meta(ident)
            if meta is None:
                raise KeelError(404, "not_found")
            data = self.store.original_path(meta["sha256"]).read_bytes()
            return {"kind": "original", "ref": ref("originals", ident), "id": ident, "meta": meta,
                    "collection": meta["collection"], "sensitivity": meta["sensitivity"],
                    "status": self.status_index().get(ref("originals", ident), "received"),
                    "revision": meta["sha256"], "data": data, "sha256": meta["sha256"]}
        if zone == "knowledge" and ident.startswith("ko_"):
            ko = m.knowledge_objects().get(ident)
            if ko is None:
                raise KeelError(404, "not_found")
            meta, body = ko
            return {"kind": "knowledge", "ref": ref("knowledge", ident), "id": ident, "meta": meta,
                    "collection": meta["collection"], "sensitivity": meta.get("sensitivity"),
                    "status": meta["status"], "revision": meta["revision"], "body": body,
                    "sha256": sha256_hex(body.encode())}
        if zone == "knowledge" and ident.startswith("pr_"):
            data = m.files.get(f"proposals/{ident}.md")
            head = _proposal_header(data, ident) if data is not None else None
            if head is None:
                raise KeelError(404, "not_found")
            meta, offset = head
            return self._proposal_item(ident, meta, data[offset:].decode())
        raise KeelError(404, "not_found")

    @staticmethod
    def _proposal_item(ident: str, meta: dict, body: str) -> dict:
        return {"kind": "proposal", "ref": ref("knowledge", ident), "id": ident, "meta": meta,
                "collection": meta.get("collection"), "sensitivity": meta.get("sensitivity"),
                "status": public_status(meta["state"]), "revision": meta.get("proposed_revision"), "body": body,
                "sha256": sha256_hex(body.encode())}

    def visible(self, m: SystemModel, p: Principal, item: dict, grants: list[Grant] | None = None) -> Grant | bool:
        """The grant that makes the item visible, True for system proposals visible by role, or False."""
        if item["kind"] == "proposal" and item["meta"]["kind"] == "system_change":
            active = self.grants_for(m, p, "read")
            if not active:
                return False
            g = self.covering_grant(m, active, item["collection"], item["sensitivity"])
            return g or (p.principal_type == "human" and any(
                m.rights_of(p.actor_id, k) for k in ("system", "grant_issue")))
        grants = grants if grants is not None else self.grants_for(m, p, "read")
        return self.covering_grant(m, grants, item["collection"], item["sensitivity"]) or False

    def get_visible(self, m: SystemModel, p: Principal, target: str) -> tuple[dict, Grant | bool]:
        try:
            zone, ident = parse_ref(target)
            if zone == "knowledge" and ident.startswith("pr_"):
                # Proposals: decide visibility from the header before the body is decoded or hashed.
                head = self.proposal_header_item(m, f"proposals/{ident}.md")
                if head is None or not self.visible(m, p, head):
                    raise KeelError(404, "not_found")
            item = self.resolve(m, target)
        except KeelError as e:
            if e.status == 400:
                raise KeelError(404, "not_found") from e
            raise
        g = self.visible(m, p, item)
        if not g:
            raise KeelError(404, "not_found")  # unknown or not visible: indistinguishable (RA §5.7)
        return item, g

    def item_view(self, m: SystemModel, item: dict, with_content: bool) -> dict:
        meta = item["meta"]
        view = {"ref": item["ref"], "id": item["id"], "kind": item["kind"], "collection": item["collection"],
                "sensitivity": item["sensitivity"], "status": item["status"], "revision": item["revision"],
                "sha256": item["sha256"], "origin": self.trust_origin(item),
                "object_revision": self.object_revision_of(item)}
        view.update(self.labels(m, item))
        if item["kind"] == "original":
            view.update(media_type=meta.get("media_type"), title=meta.get("title"), size=meta.get("size"),
                        source=meta.get("source"), source_original_time=meta.get("source_original_time"),
                        received_time=meta.get("received_time"))
            if with_content:
                if (meta.get("media_type") or "").startswith(TEXT_TYPES):
                    view["content"] = item["data"].decode("utf-8", errors="replace")
                else:
                    view["content_base64"] = base64.b64encode(item["data"]).decode()
        else:
            view["metadata"] = {k: v for k, v in meta.items() if k not in ("id", "collection", "sensitivity")}
            if "state" in view["metadata"]:
                view["metadata"]["state"] = public_status(view["metadata"]["state"])
            if with_content:
                view["content"] = item["body"]
        return view

    @coordinated
    def get_item(self, p: Principal, target: str, rid: str) -> dict:
        self.require_context_health(p)
        m = self.model()
        item, g = self.get_visible(m, p, target)
        view = self.item_view(m, item, with_content=True)
        view["authority"] = self.authority_of(m, item)
        view["context_receipt_id"] = self.context_receipt(
            p, rid, None, [item], [g.id] if isinstance(g, Grant) else [], ["none"], "items.get")
        return view

    def authority_of(self, m: SystemModel, item: dict) -> dict | None:
        col = m.collections.get(item.get("collection") or "")
        if not col:
            return None
        return {"collection": col["id"], "authoritative_source": col.get("authoritative_source"),
                "editing_authority": col.get("editing_authority", []), "ownership_basis": col.get("ownership_basis")}

    def all_items(self, m: SystemModel) -> list[dict]:
        items = [self.resolve(m, f"keel://knowledge/{i}") for i in sorted(m.knowledge_objects())]
        items += [self.resolve(m, f"keel://originals/{o['id']}") for o in self.store.all_original_meta()]
        return items

    @staticmethod
    def _proposal_paths(m: SystemModel) -> list[str]:
        return sorted(k for k in m.files if k.startswith("proposals/") and k.endswith(".md"))

    @staticmethod
    def proposal_header_item(m: SystemModel, path: str) -> dict | None:
        """Header-only proposal item (no body, no hash) for visibility checks; None if absent or damaged."""
        data = m.files.get(path)
        head = _proposal_header(data, path.removeprefix("proposals/").removesuffix(".md")) \
            if data is not None else None
        if head is None:
            return None
        meta = head[0]
        return {"kind": "proposal", "ref": ref("knowledge", meta["id"]), "id": meta["id"], "meta": meta,
                "collection": meta.get("collection"), "sensitivity": meta.get("sensitivity"),
                "status": public_status(meta["state"]), "revision": meta.get("proposed_revision"), "_path": path}

    def proposal_headers(self, m: SystemModel) -> list[dict]:
        """Header-only items of all undamaged proposals, sorted by id."""
        return [h for h in map(lambda path: self.proposal_header_item(m, path), self._proposal_paths(m)) if h]

    def damaged_proposals(self, m: SystemModel) -> list[str]:
        """Proposal files no read path can use (storage integrity check, RA §6)."""
        return [path for path in self._proposal_paths(m) if self.proposal_header_item(m, path) is None]

    @staticmethod
    def _materialize_proposal(m: SystemModel, item: dict) -> dict:
        """Hash the body and keep a bounded excerpt for indexing; only for proposals already found visible."""
        data = m.files[item["_path"]]
        offset = _proposal_header(data)[1]
        body = data[offset:]
        om = item["meta"].get("object_metadata") or {}
        head = f"{om.get('title', '')}\n{om.get('summary', '')}\n"
        text = head + body[:PROPOSAL_INDEX_CHARS * 4].decode("utf-8", errors="ignore")
        return dict(item, sha256=sha256_hex(body), index_text=text[:PROPOSAL_INDEX_CHARS])

    def context_items(self, m: SystemModel, p: Principal, grants: list[Grant], include_rejected: bool,
                      max_sensitivity: str | None = None,
                      proposal_cap: int | None = None) -> tuple[list[tuple[dict, Grant]], bool]:
        """Visible items offered to retrieve and list, with the grant that makes each visible.

        Accepted knowledge, originals and undecided knowledge proposals. Contributions are visible at once but
        labelled with their status (spec §20.2, Principle 29). A proposal is never returned as accepted content;
        an accepted proposal is represented by its knowledge object. Rejected material stays stored and is
        offered only when the caller asks for it. Proposal visibility is decided from the header before any
        body is read or hashed; with `proposal_cap`, only the newest visible proposals are kept and the second
        return value reports whether that truncated the candidates.
        """
        def allowed(item):
            if not include_rejected and item["status"] == "rejected":
                return None
            if max_sensitivity is not None and \
                    m.sensitivity_rank(item["sensitivity"]) > m.sensitivity_rank(max_sensitivity):
                return None
            return self.visible(m, p, item, grants) or None

        out = [(i, g) for i in self.all_items(m) if (g := allowed(i))]
        props = [(h, g) for h in self.proposal_headers(m)
                 if h["meta"].get("kind") in KNOWLEDGE_PROPOSALS and h["meta"].get("state") != "accepted"
                 and (g := allowed(h))]
        truncated = proposal_cap is not None and len(props) > proposal_cap
        if truncated:
            props = sorted(props, key=lambda x: (str(x[0]["meta"].get("created") or ""), x[0]["id"]),
                           reverse=True)[:proposal_cap]
        out += [(self._materialize_proposal(m, h), g) for h, g in props]
        return out, truncated

    @coordinated
    def list_items(self, p: Principal, rid: str, collection: str | None, status: str | None,
                   cursor: str | None, limit: int, include_rejected: bool = False) -> dict:
        self.require_context_health(p)
        m = self.model()
        grants = self.grants_for(m, p, "read")
        status = public_status(status)
        out, used = [], []
        # An explicit status=rejected filter is itself a request to look deeper (owner decision 2026-12-03).
        for item, g in self.context_items(m, p, grants, include_rejected or status == "rejected")[0]:
            if collection and item["collection"] != collection:
                continue
            if status and item["status"] != status:
                continue
            out.append(item)
            used.append(g.id)
        try:
            start = int(base64.urlsafe_b64decode(cursor.encode()).decode()) if cursor else 0
        except ValueError as exc:
            raise KeelError(400, "invalid_request", "bad_cursor") from exc
        page = out[start:start + limit]
        nxt = base64.urlsafe_b64encode(str(start + limit).encode()).decode() if start + limit < len(out) else None
        crid = self.context_receipt(p, rid, None, page, used, ["metadata_only"], "items.list")
        return {"items": [self.item_view(m, i, with_content=False) for i in page], "next_cursor": nxt,
                "context_receipt_id": crid, "request_id": rid}

    # ================================================================== retrieve
    def retrieval_healthy(self) -> bool:
        health = json.loads((self.store.derived / "health.json").read_text()) \
            if (self.store.derived / "health.json").exists() else {}
        h = health.get("retrieval", {})
        if not self.model().grounding:
            return True
        return h.get("healthy") is True and time.time() - h.get("checked_epoch", 0) < 26 * 3600

    def require_context_health(self, p):
        if p.principal_type == "agent_runtime" and not self.retrieval_healthy():
            raise KeelError(503, "keel_blocked", "retrieval_unhealthy")

    def search(self, m: SystemModel, question: str, candidates: list[dict],
               limit: int = 10) -> tuple[list[tuple[dict, float]], dict[str, str]]:
        docs, by_ref = {}, {}
        for item in candidates:
            if item["kind"] == "knowledge":
                if item["status"] != "accepted":
                    continue
                text = f"{item['meta'].get('title', '')}\n{item['meta'].get('summary', '')}\n{item['body']}"
            elif item["kind"] == "proposal" and "index_text" in item:
                text = item["index_text"]  # already bounded to PROPOSAL_INDEX_CHARS
            elif item["kind"] == "original" and (item["meta"].get("media_type") or "").startswith(TEXT_TYPES):
                text = f"{item['meta'].get('title') or ''}\n" + item["data"].decode("utf-8", errors="replace")
            else:
                continue
            docs[item["ref"]] = text
            by_ref[item["ref"]] = item
        return [(by_ref[r], s) for r, s in bm25(question, docs, limit=limit)], docs

    @coordinated
    def retrieve(self, p: Principal, body: dict, rid: str) -> dict:
        validate_request(body, "POST /v1/retrieve")
        question, purpose = body.get("question"), body.get("purpose")
        if not isinstance(question, str) or not question.strip() or not isinstance(purpose, str) or not purpose:
            raise KeelError(400, "invalid_request", "question_and_purpose_required")
        self.require_context_health(p)
        m = self.model()
        grants = self.grants_for(m, p, "read", body.get("grant_id"), rid)
        cap = body.get("max_sensitivity")
        if cap is not None and cap not in m.sensitivity_levels:
            raise KeelError(400, "unknown_sensitivity")
        # The candidate set is fixed by the grants before ranking; nothing widens it (RA §5.5).
        visible, truncated = self.context_items(m, p, grants, body.get("include_rejected") is True, cap,
                                                RETRIEVE_PROPOSAL_CAP)
        candidates = [i for i, _ in visible]
        granted = {i["ref"]: g.id for i, g in visible}
        limit = body.get("limit", 10)
        if not isinstance(limit, int) or not 1 <= limit <= 100:
            raise KeelError(400, "invalid_request", "limit_out_of_range")
        ranked, docs = self.search(m, question, candidates, limit)
        open_revs = defaultdict(list)
        for h in self.proposal_headers(m):
            meta = h["meta"]
            if meta.get("kind") == "knowledge_revision" and meta.get("state") in UNDECIDED:
                if self.visible(m, p, h, grants):
                    open_revs[meta["target_ref"]].append(h["ref"])
        results = []
        for item, score in ranked:
            meta = item["meta"]
            results.append({
                "ref": item["ref"], "kind": item["kind"], "status": item["status"], "revision": item["revision"],
                "excerpt": excerpt(docs[item["ref"]], question), "score": round(score, 4),
                "source_refs": list(meta.get("related_sources", [])) if item["kind"] == "knowledge" else [],
                "sensitivity": item["sensitivity"],
                "origin": self.trust_origin(item),
                "open_proposals": open_revs.get(item["ref"], []),
                **({"proposal_kind": meta["kind"], "target_ref": meta.get("target_ref")}
                   if item["kind"] == "proposal" else {}),
                **self.labels(m, item),
            })
        crid = self.context_receipt(p, rid, purpose, [i for i, _ in ranked], [granted[i["ref"]] for i, _ in ranked],
                                    ["excerpted"], "retrieve")
        return {"results": results, "sensitivity": m.most_restrictive([r["sensitivity"] for r in results]),
                "proposal_candidates": {"cap": RETRIEVE_PROPOSAL_CAP, "truncated": truncated},
                "context_receipt_id": crid, "request_id": rid}

    # ================================================================== ingest
    def ingest(self, p: Principal, body: dict, rid: str, idem: str, *, staged_from: str | None = None) -> dict:
        m = self.model()
        collection = body.get("collection")
        sensitivity = body.get("sensitivity") or m.collections.get(collection or "", {}).get(
            "default_sensitivity", "internal")
        g = self.require_grant(m, p, "ingest", collection, sensitivity, rid)
        to_utc(body.get("source_original_time"))
        encoding = body.get("item_encoding", "json")
        if "item" not in body:
            raise KeelError(400, "invalid_request", "item_required")
        item = body["item"]
        if encoding == "base64":
            try:
                data = base64.b64decode(item, validate=True)
            except Exception as exc:
                raise KeelError(400, "invalid_request", "bad_base64") from exc
            media_type = body.get("media_type", "application/octet-stream")
        elif encoding == "utf8":
            if not isinstance(item, str):
                raise KeelError(400, "invalid_request", "utf8_item_must_be_string")
            data = item.encode()
            media_type = body.get("media_type", "text/plain; charset=utf-8")
        elif encoding == "json":
            data = canonical_json(item)
            media_type = "application/json"
        else:
            raise KeelError(400, "invalid_request", "unknown_item_encoding")
        source = body.get("source") or {}
        if not isinstance(source, dict):
            raise KeelError(400, "invalid_request", "source_must_be_object")
        if m.collections[collection].get("authoritative_source") != "entity_keel":
            if not all(isinstance(source.get(k), str) and source[k] for k in ("source_ref", "source_version")):
                raise KeelError(422, "refused_by_policy", "external_source_version_required")
        if scan_for_secrets(canonical_json({k: v for k, v in body.items() if k != "item"})):
            raise KeelError(422, "refused_by_policy", "credential_material")
        if scan_for_secrets(data):
            self._quarantine(data, {"collection": collection, "request_id": rid, "reason": "credential_material"})
            self.audit("incident_candidate", p, incident_type="credential_material_in_ingest", request_id=rid)
            raise KeelError(422, "refused_by_policy", "credential_material_quarantined")
        with self.store.write_lock():
            sha, stored = self.store.put_original(data)
            oid = new_id("or")
            meta = {"id": oid, "sha256": sha, "size": len(data), "media_type": media_type, "collection": collection,
                    "sensitivity": sensitivity, "title": body.get("title"), "source": source,
                    "source_original_time": body.get("source_original_time"), "received_time": utc_now(),
                    "origin": "external_untrusted",
                    "received_by": p.actors("submitter"), "intake_package": staged_from}
            self.store.put_original_meta(meta)
            r = ref("originals", oid)
            ev, _ = self.emit("item_received", p, rid, idem=idem, grant_id=g.id, sensitivity=sensitivity,
                              collection=collection, related=[r], source={"source_type": source.get("source_type",
                              "contract_ingest"), "source_ref": source.get("source_ref")},
                              source_original_time=body.get("source_original_time"), target_ref=r, sha256=sha)
        from .checks import check_grounding
        # Health update is part of the same transaction, without adding a second ingest event.
        result = check_grounding(self, record=False)
        self.set_health("retrieval", result["passed"], result["failed"])
        return self.receipt(ev, [r], "received_preserved", sha256_hex(stored), rid)

    def _quarantine(self, data: bytes, info: dict) -> str:
        qid = new_id("qr")
        d = self.store.intake / "quarantine"
        d.mkdir(exist_ok=True)
        self.store.journal_path(d / qid)
        self.store.journal_path(d / f"{qid}.json")
        (d / qid).write_bytes(data)
        (d / f"{qid}.json").write_text(json.dumps(info))
        return qid

    def require_editor(self, m, p, collection):
        col = m.collections.get(collection, {})
        if col.get("authoritative_source") != "entity_keel":
            raise KeelError(422, "refused_by_policy", "external_authority_reference_only")
        actor = p.actor_id if p.principal_type == "human" else m.agents.get(p.subject, {}).get("owner")
        if not ({actor} | m.actor_roles(actor)) & set(col.get("editing_authority", [])):
            raise KeelError(403, "editing_authority_required")

    # ================================================================== knowledge
    @staticmethod
    def _reject_server_fields(fields: dict, current: dict | None = None) -> None:
        keys = SERVER_CONTROLLED + (("id", "collection") if current is not None else ())
        for k in keys:
            if k in fields and (current is None or fields[k] != current.get(k)):
                raise KeelError(422, "server_controlled_field", f"{k}_is_server_controlled")

    def _split_content(self, body: dict, current: dict | None) -> tuple[dict, str]:
        content = body.get("content")
        if not isinstance(content, str):
            raise KeelError(400, "invalid_request", "content_required")
        self._reject_server_fields(body, current if current is not None else None)
        fm, text = split_frontmatter(content)
        # Reserved label keys are refused unconditionally, even when equal (design §3.3, B4).
        refuse_reserved_top_level(body.get("metadata") if isinstance(body.get("metadata"), dict) else None)
        refuse_reserved_top_level(fm)
        meta = dict(body.get("metadata") or {})
        meta.update(fm)
        # YAML-derived fields must obey the same schema as JSON metadata.
        from .validation import validate_shape
        validate_shape(meta)
        if scan_for_secrets(canonical_json(meta)) or scan_for_secrets(text.encode()):
            raise KeelError(422, "refused_by_policy", "credential_material")
        self._reject_server_fields(meta, current)
        return meta, text

    def knowledge_create(self, p: Principal, body: dict, rid: str, idem: str) -> dict:
        refuse_reserved_client_fields(body)
        m = self.model()
        self._reject_server_fields(body)
        meta, text = self._split_content(body, None)
        for k in ("id", "collection"):
            if k in meta:
                raise KeelError(422, "server_controlled_field", f"{k}_is_server_controlled")
        collection = body.get("collection")
        self.require_editor(m, p, collection)
        sensitivity = body.get("sensitivity") or meta.pop("sensitivity", None) or m.collections.get(
            collection or "", {}).get("default_sensitivity", "internal")
        meta.pop("sensitivity", None)
        g = self.require_grant(m, p, "propose", collection, sensitivity, rid)
        if body.get("title"):
            meta["title"] = body["title"]
        ko, pr = new_id("ko"), new_id("pr")
        return self._write_knowledge_proposal(p, rid, idem, g, pr, "knowledge_new", ref("knowledge", ko),
                                              collection, sensitivity, None, meta, text, PROPOSED)

    def knowledge_update(self, p: Principal, ko_id: str, body: dict, rid: str, idem: str) -> dict:
        refuse_reserved_client_fields(body, {"base_object_revision"})  # request token, top level only (V2)
        m = self.model()
        item, _ = self.get_visible(m, p, f"keel://knowledge/{ko_id}")
        if item["kind"] != "knowledge":
            raise KeelError(404, "not_found")
        self.require_editor(m, p, item["collection"])
        base = body.get("base_revision")
        if not isinstance(base, str):
            raise KeelError(400, "invalid_request", "base_revision_required")
        base_obj = body.get("base_object_revision")
        meta, text = self._split_content({k: v for k, v in body.items()
                                          if k not in ("base_revision", "base_object_revision")}, item["meta"])
        for k in SERVER_CONTROLLED + ("id", "collection"):
            meta.pop(k, None)
        sensitivity = meta.pop("sensitivity", None) or item["sensitivity"]
        g = self.require_grant(m, p, "propose", item["collection"], sensitivity, rid)
        # A previous acceptance never carries into a new proposal (§3.3).
        merged = {k: v for k, v in item["meta"].items() if k not in SERVER_CONTROLLED + ("id", "collection",
                  "sensitivity", "accepted_event", "accepted_by", "base_binding") and k not in RESERVED_LABEL_KEYS}
        merged.update(meta)
        current_obj = ko_object_revision(item["meta"])
        stale = base != item["revision"] or (base_obj is not None and base_obj != current_obj)
        return self._write_knowledge_proposal(p, rid, idem, g, new_id("pr"), "knowledge_revision", item["ref"],
                                              item["collection"], sensitivity, base, merged, text,
                                              "conflicted" if stale else PROPOSED, current_revision=item["revision"],
                                              base_object_revision=base_obj, current_object_revision=current_obj)

    def _write_knowledge_proposal(self, p, rid, idem, g, pr, kind, target_ref, collection, sensitivity, base,
                                  meta, text, state, current_revision=None, base_object_revision=None,
                                  current_object_revision=None) -> dict:
        body_bytes = text.encode()
        pmeta = {"id": pr, "kind": kind, "target_ref": target_ref, "collection": collection,
                 "sensitivity": sensitivity, "base_revision": base, "proposed_revision": git_blob_sha(body_bytes),
                 "state": state, "author": p.actors("author"), "author_subject": p.subject, "created": utc_now(),
                 "object_metadata": meta}
        if kind == "knowledge_revision":
            # Full version identity of the base (§7.6, N7); a body-only base is not delegable.
            pmeta["base_object_revision"] = base_object_revision
            if base_object_revision is None:
                pmeta["base_binding"] = "body_only"
        if state == "conflicted":
            pmeta["conflict"] = {"current_revision": current_revision, "detected": utc_now()}
            if current_object_revision is not None:
                pmeta["conflict"]["current_object_revision"] = current_object_revision
        path = f"proposals/{pr}.md"
        with self.store.write_lock():
            head = self.store.commit({path: join_frontmatter(pmeta, text).encode()},
                                     f"{kind} {pr} for {target_ref} ({state})\n\nrequest {rid}")
            stored = split_frontmatter(self.store.snapshot(head)[path].decode())[1].encode()
            pref = ref("knowledge", pr)
            etype = "item_conflicted" if state == "conflicted" else "item_received"
            ev, _ = self.emit(etype, p, rid, idem=idem, grant_id=g.id, sensitivity=sensitivity,
                              collection=collection, related=[target_ref, pref], target_ref=pref, commit=head)
        rec = self.receipt(ev, [target_ref, pref], "proposed", sha256_hex(stored), rid)
        rec["versions"] = [{"ref": pref, "revision": pmeta["proposed_revision"],
                            "object_revision": proposal_object_revision(pmeta)}]
        if state == "conflicted":
            raise KeelError(409, "conflict", "stale_base_revision", _store=True, refs=rec["refs"],
                            event_id=ev["event_id"], current_revision=current_revision,
                            readback_sha256=rec["readback_sha256"])
        return rec

    # ================================================================== propose
    def propose(self, p: Principal, body: dict, rid: str, idem: str) -> dict:
        # Body, JSON metadata and content frontmatter, unconditionally (design §3.3; Codex audit point 2).
        refuse_reserved_client_fields(body)
        m = self.model()
        target, decision = body.get("target_ref"), body.get("decision")
        if bool(target) == bool(decision):
            raise KeelError(400, "invalid_request", "target_ref_xor_decision")
        pr = new_id("pr")
        pmeta = {"id": pr, "state": PROPOSED, "author": p.actors("author"), "author_subject": p.subject,
                 "created": utc_now(), "rationale": body.get("rationale"),
                 "evidence_refs": list(body.get("evidence_refs", [])), "request": body}
        grant_id, sensitivity, collection, text = None, None, None, ""
        if decision:
            if not isinstance(decision, dict) or not decision.get("decision_type"):
                raise KeelError(400, "invalid_request", "decision_type_required")
            collection = body.get("collection")
            sensitivity = body.get("sensitivity") or "internal"
            grant_id = self.require_grant(m, p, "propose", collection, sensitivity, rid).id
            pmeta.update(kind="decision", target_ref=None, decision=decision, collection=collection,
                         sensitivity=sensitivity, proposed_revision=sha256_hex(canonical_json(decision)))
        elif target.startswith("keel://system/"):
            parse_ref(target)
            if target.startswith("keel://system/delegation/") or target == "keel://system/delegation":
                raise KeelError(400, "invalid_request", "delegation_requires_endpoint")    # D1
            collection = body.get("collection")
            if collection is None:
                active = self.grants_for(m, p, "propose")
                collection = next((c for c in sorted(m.collections) if self.covering_grant(m, active, c, "internal")), None)
            sensitivity = "internal"
            if collection is None:
                raise KeelError(403, "outside_grant", "no_propose_grant")
            grant_id = self.require_grant(m, p, "propose", collection, sensitivity, rid).id
            sys_id = target.removeprefix("keel://system/")
            path = system_path(sys_id)
            if path is None or sys_id in ("keel", "founding-decision"):
                raise KeelError(400, "invalid_request", "unknown_or_immutable_system_target")
            content = body.get("content")
            if path.endswith(".md"):
                if not isinstance(content, str):
                    raise KeelError(400, "invalid_request", "text_content_required")
                new = content.encode()
            else:
                if not isinstance(content, dict):
                    raise KeelError(400, "invalid_request", "object_content_required")
                if sys_id == "decision-rights" and "governance_layer" not in content:
                    content = dict(content, governance_layer=list(m.governance_layer))
                new = yaml.safe_dump(content, sort_keys=False, allow_unicode=True).encode()
            text = new.decode()
            current = m.files.get(path)
            pmeta.update(kind="system_change", target_ref=target, system_path=path, collection=collection,
                         sensitivity="internal", base_revision=git_blob_sha(current) if current is not None else None,
                         proposed_revision=git_blob_sha(new), active=False)
        else:
            item, _ = self.get_visible(m, p, target)
            if item["kind"] == "proposal":
                raise KeelError(400, "invalid_request", "cannot_propose_on_proposal")
            grant_id = self.require_grant(m, p, "propose", item["collection"], item["sensitivity"], rid).id
            collection, sensitivity = item["collection"], item["sensitivity"]
            pmeta.update(kind="item_acceptance", target_ref=item["ref"], collection=collection,
                         sensitivity=sensitivity, proposed_revision=item["revision"])
        path = f"proposals/{pr}.md"
        with self.store.write_lock():
            head = self.store.commit({path: join_frontmatter(pmeta, text).encode()},
                                     f"proposal {pr} ({pmeta['kind']})\n\nrequest {rid}")
            stored = split_frontmatter(self.store.snapshot(head)[path].decode())[0]["request"]
            pref = ref("knowledge", pr)
            ev, _ = self.emit("decision_proposed", p, rid, idem=idem, grant_id=grant_id, sensitivity=sensitivity,
                              collection=collection, related=[x for x in (pref, pmeta.get("target_ref")) if x],
                              target_ref=pref, commit=head)
        return self.receipt(ev, [pref], "proposed", sha256_hex(canonical_json(stored)), rid)

    @coordinated
    def list_proposals(self, p: Principal, rid: str, state: str | None) -> dict:
        self.require_context_health(p)
        m = self.model()
        grants = self.grants_for(m, p, "read")
        state = public_status(state)
        out, used, listed = [], [], []
        for item in self.proposal_headers(m):  # header-first: hidden proposal bodies are never decoded
            pid = item["id"]
            if state and item["status"] != state:
                continue
            g = self.visible(m, p, item, grants)
            if not g:
                continue
            meta = item["meta"]
            out.append({"ref": item["ref"], "kind": meta["kind"], "state": item["status"],
                        "target_ref": meta.get("target_ref"), "collection": meta.get("collection"),
                        "base_revision": meta.get("base_revision"), "proposed_revision": meta.get("proposed_revision"),
                        "author": meta.get("author"), "created": meta.get("created"),
                        "rationale": meta.get("rationale"), "conflict": meta.get("conflict"),
                        "automation": self.idx().fallback.get(
                            f"{meta.get('target_ref')}|{meta.get('proposed_revision') if meta.get('kind') == 'item_acceptance' else proposal_object_revision(meta)}")})
            if isinstance(g, Grant):
                used.append(g.id)
            listed.append({"ref": item["ref"], "sha256": sha256_hex(m.files[f"proposals/{pid}.md"])})
        crid = self.context_receipt(p, rid, None, listed, used, ["metadata_only"], "proposals.list")
        return {"proposals": out, "context_receipt_id": crid, "request_id": rid}

    # ================================================================== accept
    def accept(self, p: Principal, body: dict, rid: str, idem: str) -> dict:
        if p.principal_type != "human" and (not body.get("delegation_id") or not self.settings.delegated_execution):
            self.require_human(p, "accept")         # unchanged error without a delegation (and in the rollback build)
        m = self.model()
        target, revision, outcome = body.get("target_ref"), body.get("target_revision"), body.get("outcome")
        if outcome not in OUTCOMES or not isinstance(target, str) or not isinstance(revision, str):
            raise KeelError(400, "invalid_request", "target_ref_revision_outcome_required")
        item, _ = self.get_visible(m, p, target)
        if item["kind"] == "knowledge":
            raise KeelError(400, "invalid_request", "accept_targets_a_proposal_or_original")
        # One shared gate for every route (design §7). Handlers consume its Authorization.
        authz = self.acceptance_gate(m, p, item, body)
        if item["kind"] == "original":
            if revision != item["revision"]:
                raise KeelError(409, "conflict", "revision_mismatch")
            return self._accept_original(m, p, item, outcome, body, rid, idem, authz)
        meta = item["meta"]
        if meta["state"] not in UNDECIDED:
            raise KeelError(409, "conflict", "proposal_closed")
        if revision != meta.get("proposed_revision"):
            raise KeelError(409, "conflict", "revision_mismatch")
        handler = {"knowledge_new": self._accept_knowledge, "knowledge_revision": self._accept_knowledge,
                   "system_change": self._accept_system, "item_acceptance": self._accept_item,
                   "decision": self._accept_decision}[meta["kind"]]
        return handler(m, p, item, outcome, body, rid, idem, authz)

    @staticmethod
    def _role(authz: Authorization) -> str:
        return "approver" if authz.route == "human" else "executor"

    def _accept_receipt(self, ev, refs, outcome, line, rid, acceptance, versions) -> dict:
        out = self.receipt(ev, refs, outcome, self._readback_request(line), rid)
        out.update(acceptance=acceptance, versions=versions)
        return out

    def _accept_original(self, m, p, item, outcome, body, rid, idem, authz: Authorization) -> dict:
        ids = authz.ids
        prior = self.acceptance_entry(item)
        before = {"status": item["status"], **ids["version"]}
        with self.store.write_lock():
            ev_id = new_id("ev")
            fields = self.disposition_fields(m, authz, ids, outcome, ev_id, before)
            ev, line = self.emit(OUTCOMES[outcome], p, rid, idem=idem, role=self._role(authz), event_id=ev_id,
                                 sensitivity=item["sensitivity"], collection=item["collection"],
                                 related=[item["ref"]], target_ref=item["ref"], target_revision=body["target_revision"],
                                 reason=body.get("reason"), request=body,
                                 source_adoption=({"source_ref": item["meta"]["source"].get("source_ref"),
                                                   "source_version": item["meta"]["source"].get("source_version"),
                                                   "sha256": item["sha256"]}
                                                  if m.collections[item["collection"]].get("authoritative_source") != "entity_keel" else None),
                                 **fields)
            self.emit_fire(p, authz, ids, outcome, ev)
        return self._accept_receipt(ev, [item["ref"]], outcome, line, rid, fields["acceptance"],
                                    [{"ref": item["ref"], **ids["version"]}])

    @staticmethod
    def _readback_request(line: bytes) -> str:
        return sha256_hex(canonical_json(json.loads(line)["request"]))

    def _close_proposal(self, item: dict, outcome: str, decider: dict, ev_id: str,
                        extra: dict | None = None) -> tuple[str, bytes]:
        """`decider` is the executor principal object, never a founder impersonation (N3)."""
        meta = dict(item["meta"], state=outcome, decided_by=decider, decided_at=utc_now(), decision_event=ev_id,
                    **(extra or {}))
        return f"proposals/{item['id']}.md", join_frontmatter(meta, item["body"]).encode()

    @staticmethod
    def _executor(p: Principal) -> dict:
        actor = p.actors("executor")[0]
        return {k: v for k, v in actor.items() if k != "role"}

    def _conflict(self, m, p, item, body, rid, idem, reason: str, current_revision: str | None,
                  authz: Authorization | None = None):
        """Acceptance found a stale base: keep the proposal as conflicted and answer 409."""
        ev_id = new_id("ev")
        decider = authz.executor if authz else self._executor(p)
        path, data = self._close_proposal(item, "conflicted", decider, ev_id,
                                          {"conflict": {"current_revision": current_revision, "detected": utc_now()}})
        head = self.store.commit({path: data}, f"proposal {item['id']} conflicted\n\nrequest {rid}")
        ev, _ = self.emit("item_conflicted", p, rid, idem=idem, role=self._role(authz) if authz else "approver",
                          collection=item["collection"],
                          sensitivity=item["sensitivity"], related=[item["ref"]], target_ref=item["ref"],
                          request=body, commit=head, reason=reason, decision_event_id=ev_id)
        raise KeelError(409, "conflict", reason, _store=True, refs=[item["ref"]], event_id=ev["event_id"],
                        current_revision=current_revision)

    def _accept_knowledge(self, m, p, item, outcome, body, rid, idem, authz: Authorization) -> dict:
        meta = item["meta"]
        ids = authz.ids
        target_ref = meta["target_ref"]
        ko_id = parse_ref(target_ref)[1]
        current = m.knowledge_objects().get(ko_id)
        cur_item = self.resolve(m, target_ref) if current else None
        prior = self.acceptance_entry(cur_item) if cur_item else None
        before = {"status": cur_item["status"] if cur_item else None,
                  "revision": cur_item["revision"] if cur_item else None,
                  "object_revision": ko_object_revision(current[0]) if current else None}
        with self.store.write_lock():
            if meta["kind"] == "knowledge_revision" and outcome == "accepted":
                stale = current is None or current[0]["revision"] != meta["base_revision"] or (
                    meta.get("base_object_revision") is not None and
                    ko_object_revision(current[0]) != meta["base_object_revision"])
                if stale:
                    self._conflict(m, p, item, body, rid, idem, "stale_base_revision",
                                   current[0]["revision"] if current else None, authz)
            ev_id = new_id("ev")
            fields = self.disposition_fields(m, authz, ids, outcome, ev_id, before)
            changes = dict([self._close_proposal(item, outcome, authz.executor, ev_id)])
            if outcome == "accepted":
                obj = {k: v for k, v in (meta.get("object_metadata") or {}).items()
                       if k not in RESERVED_LABEL_KEYS and k not in ("id", "collection", "sensitivity", "status",
                                                                     "revision", "base_binding")}
                ko_meta = {"id": ko_id, "collection": meta["collection"], "sensitivity": meta["sensitivity"],
                           **obj, "status": "accepted",
                           "revision": meta["proposed_revision"], "accepted_event": ev_id,
                           "accepted_by": authz.executor, "accepted_from": item["ref"],
                           # server cache of the derived labels (§8.1); the integrity check compares the two
                           "acceptance": fields["acceptance"], "reversal": None, "automation": None,
                           "trust": self.trust_after(ids, outcome, authz.route, ev_id,
                                                     prior.get("trust") if prior else None)}
                changes[f"knowledge/{ko_id}.md"] = join_frontmatter(ko_meta, item["body"]).encode()
            head = self.store.commit(changes, f"{outcome} {item['id']} -> {target_ref}\n\nrequest {rid}")
            ev, line = self._emit_with_id(ev_id, OUTCOMES[outcome], p, rid, idem=idem, role=self._role(authz),
                                          collection=meta["collection"], sensitivity=meta["sensitivity"],
                                          related=[target_ref, item["ref"]], target_ref=target_ref,
                                          proposal_ref=item["ref"], target_revision=meta["proposed_revision"],
                                          reason=body.get("reason"), request=body, commit=head, **fields)
            self.emit_fire(p, authz, ids, outcome, ev)
        return self._accept_receipt(ev, [target_ref, item["ref"]], outcome, line, rid, fields["acceptance"],
                                    [{"ref": target_ref, **ids["version"]}])

    def _emit_with_id(self, ev_id: str, *args, **kwargs) -> tuple[dict, bytes]:
        """Acceptance names its event in the commit, so the id is minted before the event is written."""
        return self.emit(*args, event_id=ev_id, **kwargs)

    def _accept_item(self, m, p, item, outcome, body, rid, idem, authz: Authorization) -> dict:
        meta = item["meta"]
        ids = authz.ids
        canonical = ids.get("canonical_item")
        before = {"status": canonical["status"] if canonical else None, **ids["version"]}
        with self.store.write_lock():
            ev_id = new_id("ev")
            fields = self.disposition_fields(m, authz, ids, outcome, ev_id, before) if canonical else {}
            path, data = self._close_proposal(item, outcome, authz.executor, ev_id)
            head = self.store.commit({path: data}, f"{outcome} {item['id']}\n\nrequest {rid}")
            ev, line = self._emit_with_id(ev_id, OUTCOMES[outcome], p, rid, idem=idem, role=self._role(authz),
                                          collection=meta["collection"], sensitivity=meta["sensitivity"],
                                          related=[meta["target_ref"], item["ref"]], target_ref=meta["target_ref"],
                                          target_revision=meta["proposed_revision"], proposal_ref=item["ref"],
                                          reason=body.get("reason"), request=body, commit=head, **fields)
            if canonical:
                self.emit_fire(p, authz, ids, outcome, ev)
        return self._accept_receipt(ev, [meta["target_ref"], item["ref"]], outcome, line, rid,
                                    fields.get("acceptance"),
                                    [{"ref": meta["target_ref"], **ids["version"]}])

    def _accept_decision(self, m, p, item, outcome, body, rid, idem, authz: Authorization) -> dict:
        if authz.route != "human":
            raise KeelError(422, "governance_requires_human", "accept_refused_for_agent_runtime")
        meta = item["meta"]
        etype = {"accepted": "decision_approved", "rejected": "decision_rejected"}.get(outcome, OUTCOMES[outcome])
        with self.store.write_lock():
            ev_id = new_id("ev")
            path, data = self._close_proposal(item, outcome, authz.executor, ev_id)
            head = self.store.commit({path: data}, f"decision {item['id']} {outcome}\n\nrequest {rid}")
            ev, line = self._emit_with_id(ev_id, etype, p, rid, idem=idem, role="approver",
                                          collection=meta["collection"], sensitivity=meta["sensitivity"],
                                          related=[item["ref"]], target_ref=item["ref"], decision=meta["decision"],
                                          approval={"approval_required": True, "approval_status": outcome},
                                          reason=body.get("reason"), request=body, commit=head)
        return self.receipt(ev, [item["ref"]], outcome, self._readback_request(line), rid)

    def _accept_system(self, m, p, item, outcome, body, rid, idem, authz: Authorization) -> dict:
        if authz.route != "human":
            raise KeelError(422, "governance_requires_human", "accept_refused_for_agent_runtime")
        meta = item["meta"]
        sys_id = meta["target_ref"].removeprefix("keel://system/")
        kind, _, ident = sys_id.partition("/")
        path = meta["system_path"]
        new = item["body"].encode()
        changes: dict[str, bytes | None] = {}
        extra_events: list[tuple[str, dict]] = []
        if outcome == "accepted":
            current = m.files.get(path)
            if (git_blob_sha(current) if current is not None else None) != meta.get("base_revision"):
                with self.store.write_lock():
                    self._conflict(m, p, item, body, rid, idem, "stale_base_revision",
                                   git_blob_sha(current) if current is not None else None, authz)
            changes[path] = new
            if not path.endswith(".md"):
                content = safe_yaml(new)
                self._validate_system_change(m, p, sys_id, kind, ident, content, changes, extra_events, meta.get("author_subject"))
            trial = dict(m.files, **{k: v for k, v in changes.items() if v is not None})
            try:
                trial_model = SystemModel(trial)
            except Exception as exc:
                raise KeelError(422, "refused_by_policy", "system_definition_invalid") from exc
            if sys_id in ("classification", "collections") or kind == "agent":
                # Impact-lowering policy changes need two distinct current founders (design §5.3, N1, D11):
                # (collection, level) pairs, ["*"], every existing delegation scope, and agent attributes
                # (newly eligible delegate, owner or affiliation). No single-member exemption.
                proposer = meta.get("author_subject")
                lowering = impact_lowering(m, trial_model, delegation_scopes(m)) or (
                    kind == "agent" and bool(agent_authority_changes(m, trial_model)))
                if lowering and not (
                        proposer != p.actor_id and all(m.is_human(a) and a in m.governance_layer
                                                       for a in (proposer, p.actor_id))):
                    raise KeelError(422, "refused_by_policy", "impact_downgrade_requires_two_founders")
            self._reconcile_delegations(m, trial_model, changes, extra_events)
        etype = {"agent": "agent_definition_updated", "grant": "access_changed"}.get(kind, "decision_approved")
        if outcome != "accepted":
            etype = OUTCOMES[outcome]
        with self.store.write_lock():
            ev_id = new_id("ev")
            ppath, pdata = self._close_proposal(item, outcome, authz.executor, ev_id)
            changes[ppath] = pdata
            head = self.store.commit(changes, f"system change {sys_id} {outcome} ({item['id']})\n\nrequest {rid}")
            ev, line = self._emit_with_id(ev_id, etype, p, rid, idem=idem, role="approver", related=[meta["target_ref"],
                                          item["ref"]], target_ref=meta["target_ref"], proposal_ref=item["ref"],
                                          target_revision=meta["proposed_revision"], reason=body.get("reason"),
                                          request=body, commit=head)
            for et, fields in extra_events:
                self.emit(et, p, rid, role="approver", commit=head, **fields)
        return self.receipt(ev, [meta["target_ref"], item["ref"]], outcome, self._readback_request(line), rid)

    def _validate_system_change(self, m, p, sys_id, kind, ident, content, changes, extra_events, proposer=None) -> None:
        me = p.actor_id
        # The single-member exemption from self-approval rules applies only to the sole member itself;
        # any non-member approver is always checked strictly (round-3 verification gap, 2026-11-22).
        strict = (not self.single_member_governance(m)) or me not in m.governance_layer
        if kind == "grant":
            if content.get("id") != ident or not content.get("actor"):
                raise KeelError(400, "invalid_request", "grant_id_and_actor_required")
            g = grant_from_dict(content)
            grantee_owner = m.agents.get(g.actor, {}).get("owner")
            if strict and (me in (g.actor, grantee_owner) or me not in m.governance_layer):
                raise KeelError(422, "refused_by_policy", "self_approval_refused")
            if g.state == "active":
                self._check_grant_within_issuer(m, p, g)
            existed = ident in m.grants
            extra_events.append(("grant_issued", {"target_ref": ref("system", f"grant/{ident}"),
                                                  "reactivated": existed}))
        elif kind == "agent":
            if content.get("id") != ident:
                raise KeelError(400, "invalid_request", "agent_id_mismatch")
            if content.get("category") in ("organization_agent", "founder_agent") and not content.get("owner"):
                raise KeelError(422, "refused_by_policy", "agent_owner_required")      # design §3.4
            unknown = [x for x in content.get("processors", []) if x not in m.processors]
            if unknown:
                raise KeelError(422, "refused_by_policy", "processor_not_permitted")
            old = m.agents.get(ident)
            material = ("data_classes", "processors", "output_recipients", "retention", "state")
            if old and any(old.get(k) != content.get(k) for k in material):
                for g in m.grants_for(ident):
                    if g.state == "active":
                        changes[f"system/grants/{g.id}.yaml"] = yaml.safe_dump(
                            dict(g.raw, state="suspended", suspended_reason="material_integration_change"),
                            sort_keys=False).encode()
                        extra_events.append(("access_changed", {"target_ref": ref("system", f"grant/{g.id}"),
                                                                "change": "suspended"}))
        elif sys_id == "collections":
            if me not in m.governance_layer:
                raise KeelError(403, "governance_member_required")
            for col in content.get("collections", []):
                old = m.collections.get(col["id"])
                if old and old.get("authoritative_source") != col.get("authoritative_source"):
                    transfer = col.get("authority_transfer", {})
                    if (transfer.get("from") != old.get("authoritative_source") or
                        transfer.get("to") != col.get("authoritative_source") or
                        not transfer.get("source_version") or not transfer.get("source_ref") or
                        not col.get("editing_authority") or transfer.get("requested_by") != proposer or
                        (strict and (transfer.get("requested_by") == me or transfer.get("requested_by") not in m.governance_layer))):
                        raise KeelError(422, "refused_by_policy", "authority_transfer_required")
                    extra_events.append(("authority_transferred", {"collection": col["id"], "transfer": transfer}))
        elif kind == "actor" and ident == me and strict:
            if set(content.get("roles", [])) - m.actor_roles(me):
                raise KeelError(422, "refused_by_policy", "self_approval_refused")
        elif sys_id == "decision-rights":
            if "governance_layer" not in content:
                # Older proposals must be re-proposed with normalization to retain exact revision binding.
                raise KeelError(422, "refused_by_policy", "governance_layer_required_repropose")
            trial = SystemModel(dict(m.files, **{"system/decision-rights.yaml": changes["system/decision-rights.yaml"]}))
            old_members, new_members = set(m.governance_layer), set(trial.governance_layer)
            if old_members != new_members and me not in old_members:
                raise KeelError(422, "refused_by_policy", "governance_change_requires_member")
            if old_members - new_members and (
                me not in new_members or proposer not in old_members or proposer == me
            ):
                raise KeelError(422, "refused_by_policy", "governance_reduction_requires_distinct_retained_member")
            if not strict:
                return
            collections = set(m.collections) | set(trial.collections) | {"__future_collection__"}
            types = {"__future_decision_type__"}
            for right in m.decision_rights + trial.decision_rights:
                for key, values in (right.get("scope") or {}).items():
                    target = collections if key == "collections" else types
                    if isinstance(values, list):
                        target.update(v for v in values if v != "*")
            for k in DECISION_RIGHT_KINDS:
                for collection in collections:
                    for decision_type in types:
                        if (trial.has_right(me, k, collection, decision_type) and
                            not m.has_right(me, k, collection, decision_type)):
                            raise KeelError(422, "refused_by_policy", "self_approval_refused")

    # ================================================================== events
    def record_event(self, p: Principal, body: dict, rid: str, idem: str) -> dict:
        m = self.model()
        etype = body.get("event_type")
        if etype in GOVERNANCE_EVENT_TYPES or etype not in m.client_event_types:
            raise KeelError(422, "refused_by_policy", "event_type_not_allowed_for_clients")
        collection = body.get("collection")
        sensitivity = body.get("sensitivity") or "internal"
        g = self.require_grant(m, p, "record_event", collection, sensitivity, rid)
        source = body.get("source") if isinstance(body.get("source"), dict) else {"source_type": "client_observation"}
        ev, line = self.emit(etype, p, rid, idem=idem, grant_id=g.id, sensitivity=sensitivity, collection=collection,
                             related=body.get("related_objects", []), source=source,
                             source_original_time=body.get("source_original_time"),
                             event_time=body.get("event_time"), summary=body.get("summary"), payload=body)
        return self.receipt(ev, [ref("events", ev["event_id"])], "recorded",
                            sha256_hex(canonical_json(json.loads(line)["payload"])), rid)

    # ================================================================== grants
    def _check_grant_within_issuer(self, m: SystemModel, p: Principal, g: Grant) -> None:
        """RA §4.4: a grant never exceeds the issuer's own rights (one issuer grant must cover it)."""
        for own in m.grants_for(p.actor_id):
            if not own.usable():
                continue
            if not set(g.data_classes) <= set(own.data_classes) or not set(g.operations) <= set(own.operations):
                continue
            if m.sensitivity_rank(g.max_sensitivity) > m.sensitivity_rank(own.max_sensitivity):
                continue
            if own.expires_at and (not g.expires_at or to_utc(_iso(g.expires_at)) > to_utc(_iso(own.expires_at))):
                continue
            if own.output_recipients and (not g.output_recipients or not set(g.output_recipients) <= set(own.output_recipients)):
                continue
            if own.retention and g.retention != own.retention:
                continue  # no ordering is assumed for unknown retention labels
            return
        raise KeelError(403, "outside_grant", "grant_exceeds_issuer")

    def grant_issue(self, p: Principal, body: dict, rid: str, idem: str) -> dict:
        self.require_human(p, "grants")
        m = self.model()
        self.require_right(m, p, "grant_issue")
        for k in ("id", "granted_by", "state", "issued_at"):
            if k in body:
                raise KeelError(422, "server_controlled_field", f"{k}_is_server_controlled")
        actor = body.get("actor")
        if actor not in m.actors and actor not in m.agents:
            raise KeelError(400, "invalid_request", "unknown_actor")
        ops, classes = body.get("operations") or [], body.get("data_classes") or []
        if not ops or set(ops) - GRANT_OPERATIONS or not classes or set(classes) - m.data_classes:
            raise KeelError(400, "invalid_request", "invalid_operations_or_data_classes")
        max_s = body.get("max_sensitivity", "internal")
        if max_s not in m.sensitivity_levels or not body.get("purpose"):
            raise KeelError(400, "invalid_request", "purpose_and_known_sensitivity_required")
        agent = m.agents.get(actor)
        if agent and agent.get("state", "active") != "active":
            raise KeelError(422, "refused_by_policy", "agent_definition_inactive")
        if actor == p.actor_id or (agent and agent.get("owner") == p.actor_id):
            if not self.single_member_governance(m):
                raise KeelError(422, "refused_by_policy", "self_grant_requires_second_governance_member")
        if not self.single_member_governance(m) and p.actor_id not in m.governance_layer:
            raise KeelError(422, "refused_by_policy", "second_governance_member_required")
        gid = new_id("gr")
        record = {"id": gid, "actor": actor, "granted_by": p.actor_id, "purpose": body["purpose"],
                  "data_classes": classes, "operations": ops, "max_sensitivity": max_s,
                  "output_recipients": body.get("output_recipients", []), "retention": body.get("retention"),
                  "expires_at": body.get("expires_at"), "state": "active", "issued_at": utc_now()}
        g = grant_from_dict(record)
        if g.expires_at:
            to_utc(_iso(g.expires_at))
        self._check_grant_within_issuer(m, p, g)
        gref = ref("system", f"grant/{gid}")
        changes = {f"system/grants/{gid}.yaml": yaml.safe_dump(record, sort_keys=False).encode()}
        extra_events: list[tuple[str, dict]] = []
        self._reconcile_delegations(m, SystemModel(dict(m.files, **changes)), changes, extra_events)
        with self.store.write_lock():
            head = self.store.commit(changes, f"grant {gid} issued to {actor}\n\nrequest {rid}")
            ev, line = self.emit("grant_issued", p, rid, idem=idem, role="issuer", related=[gref], target_ref=gref,
                                 request=body, commit=head)
            self.emit("access_changed", p, rid, role="issuer", related=[gref], target_ref=gref, change="grant_issued",
                      cause_event_id=ev["event_id"])
            for et, fields in extra_events:
                self.emit(et, p, rid, role="issuer", commit=head, **fields)
        return self.receipt(ev, [gref], "issued", self._readback_request(line), rid)

    def grant_revoke(self, p: Principal, gid: str, rid: str, idem: str) -> dict:
        self.require_human(p, "grants")
        m = self.model()
        self.require_right(m, p, "grant_issue")
        g = m.grants.get(gid)
        if g is None:
            raise KeelError(404, "not_found")
        if g.state == "revoked":
            raise KeelError(409, "conflict", "already_revoked")
        record = dict(g.raw, state="revoked", revoked_at=utc_now(), revoked_by=p.actor_id)
        gref = ref("system", f"grant/{gid}")
        changes = {f"system/grants/{gid}.yaml": yaml.safe_dump(record, sort_keys=False).encode()}
        extra_events: list[tuple[str, dict]] = []
        self._reconcile_delegations(m, SystemModel(dict(m.files, **changes)), changes, extra_events)
        with self.store.write_lock():
            head = self.store.commit(changes, f"grant {gid} revoked\n\nrequest {rid}")
            ev, line = self.emit("grant_revoked", p, rid, idem=idem, role="revoker", related=[gref], target_ref=gref,
                                 request={"grant_id": gid}, commit=head)
            self.emit("access_changed", p, rid, role="revoker", related=[gref], target_ref=gref,
                      change="grant_revoked", cause_event_id=ev["event_id"])
            for et, fields in extra_events:
                self.emit(et, p, rid, role="revoker", commit=head, **fields)
        return self.receipt(ev, [gref], "revoked", self._readback_request(line), rid)

    # ================================================================== credentials
    def issue_credential(self, principal: str, m: SystemModel, *, expires_at: str | None = None,
                         label: str | None = None) -> tuple[dict, str]:
        """Create a credential record (hash only) and return (record, token). Caller holds the lock."""
        if scan_for_secrets(canonical_json({"label": label, "expires_at": expires_at})):
            raise KeelError(422, "refused_by_policy", "credential_material")
        token = "keel_" + pysecrets.token_urlsafe(32)
        cid = new_id("cr")
        if m.is_human(principal):
            rec = {"id": cid, "principal_type": "human", "actor_id": principal}
        elif principal in m.agents:
            rec = {"id": cid, "principal_type": "agent_runtime", "agent_definition": principal,
                   "runtime_id": new_id("rt")}
        else:
            raise KeelError(400, "invalid_request", "unknown_principal")
        rec.update(hash=sha256_hex(token.encode()), created=utc_now(), expires_at=expires_at, label=label,
                   revoked_at=None)
        creds = self.store.secret_load("credentials.json", {})
        creds[cid] = rec
        self.store.secret_save("credentials.json", creds)
        return rec, token

    def credential_issue(self, p: Principal, body: dict, rid: str, idem: str) -> dict:
        self.require_human(p, "credentials")
        m = self.model()
        principal = body.get("principal")
        if m.is_human(principal):
            if principal != p.actor_id:
                raise KeelError(403, "human_credential_subject_only")
        else:
            self.require_right(m, p, "grant_issue")
        agent = m.agents.get(principal or "")
        if agent and agent.get("owner") != p.actor_id:
            if p.actor_id not in m.governance_layer:
                raise KeelError(403, "agent_credential_authority_required")
            for grant in m.grants_for(principal):
                if grant.usable():
                    self._check_grant_within_issuer(m, p, grant)
        if agent and agent.get("state", "active") != "active":
            raise KeelError(422, "refused_by_policy", "agent_definition_inactive")
        if body.get("expires_at"):
            to_utc(body["expires_at"])
        with self.store.write_lock():
            if m.is_human(principal):
                creds = self.store.secret_load("credentials.json", {})
                for c in creds.values():
                    if c.get("actor_id") == principal:
                        c["revoked_at"] = utc_now()
                self.store.secret_save("credentials.json", creds)
            rec, token = self.issue_credential(principal, m, expires_at=body.get("expires_at"),
                                               label=body.get("runtime"))
            cref = ref("system", f"credential/{rec['id']}")
            ev, line = self.emit("access_changed", p, rid, idem=idem, role="issuer", related=[cref], target_ref=cref,
                                 change="credential_issued", principal=principal, runtime=rec.get("runtime_id"),
                                 request=body)
        out = self.receipt(ev, [cref], "issued", self._readback_request(line), rid)
        out["credential"] = {"id": rec["id"], "token": token, "principal_type": rec["principal_type"],
                             "runtime_id": rec.get("runtime_id"), "expires_at": rec.get("expires_at")}
        return out

    def _limit_failed_attempt(self, source, digest, *, redemption=False):
        now = time.monotonic()
        buckets = self._redeem_rate if redemption else self._preauth
        limit = min(5, self.settings.rate_limit_per_minute) if redemption else self.settings.rate_limit_per_minute
        # Expire buckets, and fail closed for unknown keys at capacity (no eviction bypass).
        for key in list(buckets):
            q = buckets[key]
            while q and q[0] < now - 60:
                q.popleft()
            if not q:
                del buckets[key]
        keys = [("source", source), ("digest", digest)]
        if any(len(buckets.get(key, ())) >= limit for key in keys) or len(buckets) + sum(key not in buckets for key in keys) > 4096:
            raise KeelError(429, "rate_limited")
        for key in keys:
            buckets.setdefault(key, deque()).append(now)

    @coordinated
    def limit_enrollment_attempts(self, source="local", code=None):
        digest = sha256_hex(str(code or "missing").encode())
        self._limit_failed_attempt(source, digest, redemption=True)

    def enrollment_start(self, p, rid):
        self.require_human(p, "human_enrollment")
        return self.create_enrollment(p.actor_id, rid)

    def create_enrollment(self, subject, rid):
        """Subject-authenticated enrollment, or audited host CLI identity verification."""
        if not self.model().is_human(subject):
            raise KeelError(400, "unknown_principal")
        code = pysecrets.token_urlsafe(32)
        eid = new_id("en")
        with self.store.write_lock():
            entries = self.store.secret_load("enrollments.json", {})
            entries[eid] = {"subject": subject, "code_hash": sha256_hex(code.encode()), "approved_by": None,
                            "expires_epoch": time.time() + 1800, "redeemed": False}
            self.store.secret_save("enrollments.json", entries)
            self.emit("access_changed", None, rid, change="enrollment_requested", enrollment_id=eid, subject=subject)
        return {"enrollment_id": eid, "enrollment_code": code, "expires_in_seconds": 1800}

    def enrollment_approve(self, p, eid, rid):
        self.require_human(p, "human_recovery")
        m = self.model()
        if p.actor_id not in m.governance_layer:
            raise KeelError(403, "governance_member_required")
        with self.store.write_lock():
            entries = self.store.secret_load("enrollments.json", {})
            e = entries.get(eid)
            if not e or e["redeemed"] or e["expires_epoch"] < time.time():
                raise KeelError(404, "not_found")
            if e["subject"] == p.actor_id:
                raise KeelError(403, "second_governance_member_required")
            e["approved_by"] = p.actor_id
            self.store.secret_save("enrollments.json", entries)
            self.emit("access_changed", p, rid, change="enrollment_approved", enrollment_id=eid, subject=e["subject"])
        return {"enrollment_id": eid, "approved": True}

    @coordinated
    def enrollment_redeem(self, eid, code, subject, rid):
        # A one-time subject-held code is the independent authentication factor. The approver never has it.
        with self.store.write_lock():
            entries = self.store.secret_load("enrollments.json", {})
            e = entries.get(eid)
            if (not isinstance(code, str) or not e or e["subject"] != subject or e["redeemed"] or
                e["expires_epoch"] < time.time() or not e["approved_by"] or
                not pysecrets.compare_digest(e["code_hash"], sha256_hex(code.encode()))):
                raise KeelError(403, "enrollment_refused")
            m = self.model()
            if e["approved_by"] not in m.governance_layer or not m.is_human(subject):
                raise KeelError(403, "enrollment_refused")
            self.store.begin_transaction({"enrollment_id": eid})
            try:
                e["redeemed"] = True
                self.store.secret_save("enrollments.json", entries)
                creds = self.store.secret_load("credentials.json", {})
                for c in creds.values():
                    if c.get("actor_id") == subject:
                        c["revoked_at"] = utc_now()
                self.store.secret_save("credentials.json", creds)
                rec, token = self.issue_credential(subject, m, label="human_recovery")
                self.emit("access_changed", None, rid, change="enrollment_redeemed", enrollment_id=eid,
                          subject=subject, approved_by=e["approved_by"], credential_id=rec["id"])
                self.store.finish_transaction()
            except BaseException:
                self.store.recover_transaction()
                raise
        return {"credential": {"id": rec["id"], "token": token, "principal_type": "human"}}

    def credential_revoke(self, p: Principal | None, cid: str, rid: str, idem: str | None,
                          break_glass: dict | None = None) -> dict:
        if p is not None:
            self.require_human(p, "credentials")
            self.require_right(self.model(), p, "grant_issue")
        with self.store.write_lock():
            creds = self.store.secret_load("credentials.json", {})
            rec = creds.get(cid)
            if rec is None:
                raise KeelError(404, "not_found")
            if rec.get("revoked_at"):
                raise KeelError(409, "conflict", "already_revoked")
            rec["revoked_at"] = utc_now()
            self.store.secret_save("credentials.json", creds)
            cref = ref("system", f"credential/{cid}")
            ev, line = self.emit("access_changed", p, rid, idem=idem, role="revoker", related=[cref], target_ref=cref,
                                 change="credential_revoked", request={"credential_id": cid},
                                 break_glass=break_glass)
        return self.receipt(ev, [cref], "revoked", self._readback_request(line), rid)

    # ================================================================== discovery / identity / status
    @staticmethod
    def well_known() -> dict:
        return {"keel_version": KEEL_VERSION, "api_versions": API_VERSIONS,
                "export_format_version": EXPORT_FORMAT_VERSION,
                "functions": ["ingest", "retrieve", "items", "knowledge", "propose", "proposals", "accept", "events",
                              "grants", "credentials", "enrollments", "exports", "intake-packages", "delegations",
                              "reversals", "automation"],
                "endpoints": {"whoami": "/v1/whoami", "status": "/v1/status", "ingest": "/v1/ingest",
                              "retrieve": "/v1/retrieve", "items": "/v1/items", "knowledge": "/v1/knowledge",
                              "propose": "/v1/propose", "proposals": "/v1/proposals", "accept": "/v1/accept",
                              "events": "/v1/events", "grants": "/v1/grants", "credentials": "/v1/credentials",
                              "enrollments": "/v1/enrollments",
                              "enrollment_approve": "/v1/enrollments/{id}/approve",
                              "enrollment_redeem": "/v1/enrollments/{id}/redeem",
                              "exports": "/v1/exports", "intake_packages": "/v1/intake-packages",
                              "delegations": "/v1/delegations", "reversals": "/v1/reversals",
                              "automation_feed": "/v1/automation/feed",
                              "automation_summaries": "/v1/automation/summaries/{date}"}}

    def whoami(self, p: Principal) -> dict:
        m = self.model()
        return {"principal_type": p.principal_type, "actor_id": p.actor_id, "agent_definition": p.agent_definition,
                "runtime_id": p.runtime_id, "credential_id": p.credential_id, "credential_expires_at": p.expires_at,
                "entity_id": m.keel.get("entity_id"),
                "grants": [{"id": g.id, "purpose": g.purpose, "data_classes": g.data_classes,
                            "operations": g.operations, "max_sensitivity": g.max_sensitivity,
                            "expires_at": g.expires_at, "state": "expired" if g.state == "active" and g.expired()
                            else g.state} for g in m.grants_for(p.subject)]}

    def status(self, p: Principal) -> dict:
        m = self.model()
        health_path = self.store.derived / "health.json"
        health = json.loads(health_path.read_text()) if health_path.exists() else {}
        human = p.principal_type == "human"
        any_grant = bool([g for g in m.grants_for(p.subject) if g.usable()])
        authorized = {
            "contract_service": True, "intake": any_grant, "retrieval": any_grant, "intake_packages": any_grant,
            "governance": human and bool(m.rights_of(p.actor_id, "accept") or m.rights_of(p.actor_id, "system")),
            "audit": human and bool(m.rights_of(p.actor_id, "audit")),
            "integrity_checks": False, "exports": human and bool(m.rights_of(p.actor_id, "export")),
            "enrichment": False, "channel_agent": False,
            "standing_authority": human and p.actor_id in m.governance_layer,
        }
        implemented = {f: f not in ("enrichment", "channel_agent") for f in FUNCTIONS}
        now = time.time()
        out = {}
        for f in FUNCTIONS:
            h = health.get(f)
            if h is None:
                healthy = "unknown" if implemented[f] and f in ("retrieval", "audit", "integrity_checks",
                                                                "standing_authority") else (
                    True if implemented[f] else "unknown")
                checked = None
            else:
                age = now - h.get("checked_epoch", 0)
                healthy = ("unknown" if h["healthy"] is None else h["healthy"]) if age < 26 * 3600 else "stale"
                checked = h.get("checked_at")
            out[f] = {"implemented": implemented[f], "installed": implemented[f], "enabled": implemented[f],
                      "authorized": authorized[f], "reachable": implemented[f], "healthy": healthy,
                      "last_checked": checked}
        return {"functions": out, "signing": "enabled" if self.store.signer.enabled else "disabled_unsigned",
                "time": utc_now()}

    def set_health(self, function: str, healthy: bool | None, detail: Any = None) -> None:
        path = self.store.derived / "health.json"
        with self.store.write_lock():
            health = json.loads(path.read_text()) if path.exists() else {}
            health[function] = {"healthy": healthy, "checked_at": utc_now(), "checked_epoch": time.time(),
                                "detail": detail}
            self.store.journal_path(path)
            path.write_text(json.dumps(health, indent=1))


def _iso(value: Any) -> str:
    s = str(value)
    return s + "T00:00:00+00:00" if len(s) == 10 else s

