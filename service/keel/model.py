# SPDX-License-Identifier: Apache-2.0
"""System-zone definitions, loaded only from the service's trusted (self-made) commit (RA §3.1)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

import yaml

from .util import parse_time, split_frontmatter, safe_yaml, KeelError
import re

# Paths of single-file System-zone definitions, by logical id (keel://system/<id>).
SYSTEM_FILES = {
    "keel": "system/keel.yaml",
    "roles": "system/roles.yaml",
    "decision-rights": "system/decision-rights.yaml",
    "circles": "system/circles.yaml",
    "classification": "system/classification.yaml",
    "boundaries": "system/boundaries.yaml",
    "guarded-actions": "system/guarded-actions.yaml",
    "retention": "system/retention.yaml",
    "collections": "system/collections.yaml",
    "processors": "system/processors.yaml",
    "deployment": "system/deployment.yaml",
    "audit-settings": "system/audit-settings.yaml",
    "checks/grounding": "system/checks/grounding.yaml",
    "provisioning-manifest": "system/provisioning-manifest.yaml",
}
# Per-record definitions: keel://system/<kind>/<id>
SYSTEM_DIRS = {"actor": "system/actors", "agent": "system/agents", "grant": "system/grants",
               "delegation": "system/delegations"}
TEXT_FILES = {"terms": "system/terms.md", "founding-decision": "system/founding-decision.md"}

DECISION_RIGHT_KINDS = {"accept", "grant_issue", "export", "audit", "system", "delegate_own_agent"}
# Phase A (scoped delegations): restrictive classification of data classes and collections (design §5.1, C3).
SECURITY_CLASSES = ("ordinary", "foundation", "board")   # known values; ordering is not used
IMPACT_LEVELS = ("normal", "high")                        # decision-right scope key `max_impact` (§4.3, C8)
GRANT_OPERATIONS = {"read", "ingest", "propose", "record_event"}


def system_path(sys_id: str) -> str | None:
    if sys_id in SYSTEM_FILES:
        return SYSTEM_FILES[sys_id]
    if sys_id in TEXT_FILES:
        return TEXT_FILES[sys_id]
    kind, _, ident = sys_id.partition("/")
    if kind in SYSTEM_DIRS and re.fullmatch(r"[A-Za-z0-9_-]+", ident):
        return f"{SYSTEM_DIRS[kind]}/{ident}.yaml"
    return None


@dataclass
class Grant:
    id: str
    actor: str                     # human actor id or agent definition id
    granted_by: str
    purpose: str
    data_classes: list[str]
    operations: list[str]
    max_sensitivity: str
    expires_at: str | None
    state: str = "active"          # active | suspended | revoked
    output_recipients: list[str] = field(default_factory=list)
    retention: str | None = None
    raw: dict = field(default_factory=dict)

    def expired(self, now: datetime | None = None) -> bool:
        if not self.expires_at:
            return False
        exp = parse_time(str(self.expires_at))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return (now or datetime.now(timezone.utc)) >= exp

    def usable(self) -> bool:
        return self.state == "active" and not self.expired()


class SystemModel:
    def __init__(self, files: dict[str, bytes]):
        self.files = files
        for path, data in files.items():
            if path.startswith("system/") and path.endswith(".yaml"):
                validate_definition(safe_yaml(data))

        def y(path: str) -> dict:
            data = files.get(path)
            return (safe_yaml(data) or {}) if data else {}

        self.keel = y(SYSTEM_FILES["keel"]).get("keel", {})
        self.roles = {r["id"]: r for r in y(SYSTEM_FILES["roles"]).get("roles", [])}
        dr = y(SYSTEM_FILES["decision-rights"])
        self.decision_rights = dr.get("decision_rights", [])
        self.governance_layer: list[str] = dr.get("governance_layer", [])
        if SYSTEM_FILES["decision-rights"] in files and (
            not isinstance(self.governance_layer, list) or not self.governance_layer or
            any(not isinstance(a, str) for a in self.governance_layer) or
            len(set(self.governance_layer)) != len(self.governance_layer)
        ):
            raise KeelError(422, "refused_by_policy", "invalid_governance_layer")
        cls = y(SYSTEM_FILES["classification"])
        self.sensitivity_levels: list[str] = cls.get("sensitivity_levels", ["public", "internal", "confidential"])
        self.classification = cls
        self.data_class_records = {d["id"]: d for d in cls.get("data_classes", [])}
        self.data_classes = set(self.data_class_records)
        self.client_event_types = set(cls.get("client_event_types", []))
        self.collections = {c["id"]: c for c in y(SYSTEM_FILES["collections"]).get("collections", [])}
        self.processors = {p["id"]: p for p in y(SYSTEM_FILES["processors"]).get("processors", [])}
        self.grounding = y(SYSTEM_FILES["checks/grounding"]).get("questions", [])
        self.audit_settings = y(SYSTEM_FILES["audit-settings"])
        self.actors: dict[str, dict] = {}
        self.agents: dict[str, dict] = {}
        self.grants: dict[str, Grant] = {}
        self.delegations: dict[str, dict] = {}
        for path, data in files.items():
            if path.startswith("system/actors/"):
                a = safe_yaml(data)
                self.actors[a["id"]] = a
            elif path.startswith("system/agents/"):
                a = safe_yaml(data)
                self.agents[a["id"]] = a
            elif path.startswith("system/grants/"):
                g = safe_yaml(data)
                self.grants[g["id"]] = grant_from_dict(g)
            elif path.startswith("system/delegations/") and path.endswith(".yaml"):
                rec = saa_from_dict(safe_yaml(data))
                if path != f"system/delegations/{rec['id']}.yaml":
                    raise KeelError(422, "refused_by_policy", "invalid_delegation_record")
                self.delegations[rec["id"]] = rec
        if any(not self.is_human(a) for a in self.governance_layer):
            raise KeelError(422, "refused_by_policy", "governance_members_must_be_existing_humans")

    # ---- sensitivity
    def sensitivity_rank(self, level: str | None) -> int:
        if level not in self.sensitivity_levels:
            return len(self.sensitivity_levels)  # unknown is most restrictive (fail closed)
        return self.sensitivity_levels.index(level)

    def most_restrictive(self, levels: list[str]) -> str | None:
        return max(levels, key=self.sensitivity_rank) if levels else None

    # ---- actors, roles, decision rights
    def is_human(self, actor_id: str) -> bool:
        return self.actors.get(actor_id, {}).get("principal_type") == "human"

    def actor_roles(self, actor_id: str) -> set[str]:
        return set(self.actors.get(actor_id, {}).get("roles", []))

    def rights_of(self, actor_id: str, kind: str) -> list[dict]:
        holders = {actor_id} | self.actor_roles(actor_id)
        return [r for r in self.decision_rights if r.get("kind") == kind and holders & set(r.get("holders", []))]

    def has_right(self, actor_id: str, kind: str, collection: str | None = None,
                  decision_type: str | None = None, max_impact: str | None = None) -> bool:
        for r in self.rights_of(actor_id, kind):
            scope = r.get("scope") or {}
            cols = scope.get("collections", "*")
            types = scope.get("decision_types", "*")
            if collection is not None and not (cols == "*" or "*" in cols or collection in cols):
                continue
            if decision_type is not None and not (types == "*" or "*" in types or decision_type in types):
                continue
            # `max_impact` (Phase A, §4.3): a right limited to normal impact never covers a high-impact request.
            held = scope.get("max_impact")
            if max_impact is not None and held is not None and \
                    IMPACT_LEVELS.index(held) < IMPACT_LEVELS.index(max_impact):
                continue
            return True
        return False

    def collection_class(self, collection: str) -> str | None:
        return self.collections.get(collection, {}).get("data_class")

    def grants_for(self, actor_or_agent: str) -> list[Grant]:
        return [g for g in self.grants.values() if g.actor == actor_or_agent]

    def knowledge_objects(self) -> dict[str, tuple[dict, str]]:
        out = {}
        for path, data in self.files.items():
            if path.startswith("knowledge/") and path.endswith(".md"):
                meta, body = split_frontmatter(data.decode())
                out[meta["id"]] = (meta, body)
        return out

    def proposals(self) -> dict[str, tuple[dict, str]]:
        out = {}
        for path, data in self.files.items():
            if path.startswith("proposals/") and path.endswith(".md"):
                meta, body = split_frontmatter(data.decode())
                out[meta["id"]] = (meta, body)
        return out


def grant_from_dict(g: dict) -> Grant:
    return Grant(
        id=g["id"], actor=g["actor"], granted_by=g.get("granted_by", ""), purpose=g.get("purpose", ""),
        data_classes=list(g.get("data_classes", [])), operations=list(g.get("operations", [])),
        max_sensitivity=g.get("max_sensitivity", "internal"),
        expires_at=str(g["expires_at"]) if g.get("expires_at") else None, state=g.get("state", "active"),
        output_recipients=list(g.get("output_recipients", [])), retention=g.get("retention"), raw=g,
    )


def validate_definition(doc):
    list_objects = {"roles", "decision_rights", "collections", "data_classes", "questions", "processors", "circles"}
    for k, value in doc.items():
        if k in list_objects and not isinstance(value, list):
            raise KeelError(400, "invalid_request", "definition_list_required")
        if k in list_objects and any(not isinstance(row, dict) for row in value):
            # Agent definitions use string lists of processors/data classes/roles instead.
            if "id" not in doc or k not in ("processors", "data_classes", "roles") or any(not isinstance(row, str) for row in value):
                raise KeelError(400, "invalid_request", "definition_record_required")
        if isinstance(value, list):
            for row in value:
                if isinstance(row, dict):
                    for field in ("holders", "editing_authority", "roles", "members", "expected_refs"):
                        if field in row and (not isinstance(row[field], list) or any(not isinstance(x, str) for x in row[field])):
                            raise KeelError(400, "invalid_request", "definition_string_list_required")
                    scope = row.get("scope", {})
                    if not isinstance(scope, dict):
                        raise KeelError(400, "invalid_request", "definition_scope_required")
                    for scope_key, scope_value in scope.items():
                        if scope_key == "max_impact":
                            if scope_value not in IMPACT_LEVELS:
                                raise KeelError(400, "invalid_request", "invalid_max_impact")
                            continue
                        if scope_value != "*" and (not isinstance(scope_value, list) or any(not isinstance(x, str) for x in scope_value)):
                            raise KeelError(400, "invalid_request", "definition_scope_list_required")
                    if k in ("data_classes", "collections") and "security_class" in row and \
                            row["security_class"] not in SECURITY_CLASSES:
                        raise KeelError(400, "invalid_request", "invalid_security_class")
    if "form" in doc:
        validate_saa(doc)
    if "principal_type" in doc and doc["principal_type"] != "human":
        raise KeelError(422, "refused_by_policy", "actors_must_be_human")
    if "actor" in doc:
        for field in ("data_classes", "operations", "output_recipients"):
            value = doc.get(field, [])
            if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
                raise KeelError(400, "invalid_request", "grant_string_list_required")
        if doc.get("state", "active") not in ("active", "suspended", "revoked"):
            raise KeelError(400, "invalid_request", "invalid_grant_state")


# ---------------------------------------------------------------------------- scoped delegations (Phase A)
SAA_FORMS = ("delegation",)                     # Phase B adds "rule"
SAA_STATES = ("awaiting_second", "active", "suspended", "expired", "ended")
SAA_SERVER_KEYS = ("generation", "created_at", "created_by", "effective_expires_at", "expiry_capped_by", "impact",
                   "impact_reasons", "eligible_confirmers", "dependencies", "dependencies_sha256", "terms_sha256",
                   "record_sha256", "own_agent_of", "operationalizes", "state", "state_reason", "state_changed_at",
                   "state_changed_by", "confirmations", "second_review", "pending_renewal", "lineage")
FIXED_CONFIDENCE = {"match": "exact", "fallback": "proposal"}


def validate_saa(doc: dict) -> None:
    """Shared record format of design §3.2 (form: delegation). A malformed record makes the model invalid."""
    def bad():
        raise KeelError(422, "refused_by_policy", "invalid_delegation_record")
    try:
        if not isinstance(doc.get("id"), str) or not re.fullmatch(r"dl_[0-9a-f]{20}", doc["id"]):
            bad()
        if doc.get("form") not in SAA_FORMS or doc.get("record_version") != 1:
            bad()
        if set(doc) != {"id", "form", "record_version", "definition", "confidence", "server"}:
            bad()
        if doc["confidence"] != FIXED_CONFIDENCE:
            bad()
        from .validation import DelegationDefinition
        DelegationDefinition.model_validate(doc["definition"])
        server = doc["server"]
        if not isinstance(server, dict) or set(server) != set(SAA_SERVER_KEYS):
            bad()
        if server["state"] not in SAA_STATES or server["impact"] not in IMPACT_LEVELS:
            bad()
        if type(server["generation"]) is not int or server["generation"] < 1:
            bad()
        for key in ("terms_sha256", "record_sha256", "dependencies_sha256"):
            if not isinstance(server[key], str) or not re.fullmatch(r"[0-9a-f]{64}", server[key]):
                bad()
        if not isinstance(server["eligible_confirmers"], list) or not isinstance(server["confirmations"], list):
            bad()
        if not isinstance(server["dependencies"], dict):
            bad()
    except KeelError:
        raise
    except Exception:
        bad()


def saa_from_dict(doc: dict) -> dict:
    validate_saa(doc)
    return doc
