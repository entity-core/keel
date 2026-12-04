# SPDX-License-Identifier: Apache-2.0
"""Phase A policy functions: impact, eligibility, dependencies and digests (design §3.5, §4, §5).

Pure functions over a SystemModel. Nothing here reads content or client metadata (Principle 28).
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any

from .model import SECURITY_CLASSES, SystemModel
from .util import canonical_json, sha256_hex

HIGH_SECURITY_CLASSES = {"foundation", "board"}
DIGEST_KINDS = ("accept", "grant_issue", "delegate_own_agent")   # decision rights bound in `dependencies`
KNOWLEDGE_KINDS = ("knowledge_new", "knowledge_revision")
# Frontmatter keys of a knowledge object that the service writes; everything else is client frontmatter.
KO_SERVER_KEYS = {"id", "collection", "sensitivity", "status", "revision", "accepted_event", "accepted_by",
                  "accepted_from", "acceptance", "reversal", "automation", "trust", "base_binding"}


def jsonable(value: Any) -> Any:
    """YAML values as JSON values (dates become ISO strings) so they can be digested canonically."""
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def digest(value: Any) -> str:
    return sha256_hex(canonical_json(jsonable(value)))


# ---------------------------------------------------------------------------- impact (§5.1)
def security_classes(m: SystemModel, col_id: str) -> set:
    col = m.collections.get(col_id, {})
    dc = m.data_class_records.get(col.get("data_class"), {})
    # Both apply: a collection override can add restriction, never remove a data class's (N1).
    return {dc.get("security_class"), col.get("security_class")} - {None} or {None}


def high_impact_rank(m: SystemModel) -> int:
    lvl = m.classification.get("high_impact_from", "confidential")
    return m.sensitivity_levels.index(lvl) if lvl in m.sensitivity_levels else 0   # unknown: everything high


def scoped_collections(m: SystemModel, collections: list[str]) -> list[str]:
    return sorted(m.collections) if collections == ["*"] else list(collections)


def impact_of(m: SystemModel, collections: list[str], sensitivity: str | None) -> tuple[str, list[str]]:
    reasons = []
    cols = scoped_collections(m, collections)
    if collections == ["*"] or set(cols) >= set(m.collections):
        reasons.append("all_collections")
    for c in cols:
        for sc in security_classes(m, c):
            if sc is None:
                reasons.append(f"unclassified:{c}")                    # fail closed
            elif sc not in SECURITY_CLASSES:
                reasons.append(f"unknown_security_class:{c}")          # fail closed (N1)
            elif sc in HIGH_SECURITY_CLASSES:
                reasons.append(f"{sc}:{c}")
        if m.sensitivity_rank(m.collections.get(c, {}).get("default_sensitivity")) >= high_impact_rank(m):
            reasons.append(f"collection_default_sensitivity:{c}")
    if m.sensitivity_rank(sensitivity) >= high_impact_rank(m):         # rank, not name; unknown ranks highest
        reasons.append("sensitivity_rank")
    return ("high" if reasons else "normal"), sorted(set(reasons))


def impact_lowering(m_old: SystemModel, m_new: SystemModel, scopes: list[tuple[list[str], str]] = ()) -> bool:
    """§5.3: some (collection, level) pair, or the pseudo-scope ["*"], is high under m_old and normal under m_new.

    Collections and levels removed in the change count as lowering. `scopes` are the (collections, max_sensitivity)
    scopes of existing delegation records (and pending renewals): a change that lowers the impact of any of them is
    lowering too, which catches collection-set changes such as adding a collection to the entity so that an
    explicit scope stops covering "all collections" (Codex audit point 3, second scenario).
    """
    if set(m_old.collections) - set(m_new.collections) or set(m_old.sensitivity_levels) - set(m_new.sensitivity_levels):
        return True
    for cols, s in scopes:
        if impact_of(m_old, cols, s)[0] == "high" and impact_of(m_new, cols, s)[0] == "normal":
            return True
    cols = sorted(set(m_old.collections) | set(m_new.collections))
    levels = list(dict.fromkeys(list(m_old.sensitivity_levels) + list(m_new.sensitivity_levels)))
    for s in levels:
        if impact_of(m_old, ["*"], s)[0] == "high" and impact_of(m_new, ["*"], s)[0] == "normal":
            return True
        for c in cols:
            if impact_of(m_old, [c], s)[0] == "high" and impact_of(m_new, [c], s)[0] == "normal":
                return True
    return False


def delegation_scopes(m: SystemModel) -> list[tuple[list[str], str]]:
    """Scopes of every non-terminal delegation record and pending renewal, for the §5.3 lowering test."""
    out = []
    for rec in m.delegations.values():
        s = rec["server"]
        if s.get("state") == "ended":
            continue
        out.append((rec["definition"]["scope"]["collections"], rec["definition"]["scope"]["max_sensitivity"]))
        cand = (s.get("pending_renewal") or {}).get("candidate")
        if cand:
            out.append((cand["definition"]["scope"]["collections"], cand["definition"]["scope"]["max_sensitivity"]))
    return out


def agent_authority_changes(m_old: SystemModel, m_new: SystemModel) -> list[str]:
    """§5.3 agent attributes (C-D1, Codex audit point 3): agents made newly eligible as delegates, or whose
    recorded owner or affiliation changed. Each such change needs two distinct current founders, because owner
    decides the own-agent right (§4.2, §23.5) and eligibility decides who can receive delegated authority."""
    out = []
    for aid in sorted(m_new.agents):
        old, new = m_old.agents.get(aid), m_new.agents[aid]
        if eligible_delegate(m_new, aid) and not eligible_delegate(m_old, aid):
            out.append(f"newly_eligible:{aid}")
        if old is not None and (old.get("owner") != new.get("owner") or
                                old.get("affiliation") != new.get("affiliation")):
            out.append(f"owner_or_affiliation:{aid}")
    return out


# ---------------------------------------------------------------------------- eligibility (§4.1, §4.2)
def eligible_delegate(m: SystemModel, agent_id: str) -> bool:
    a = m.agents.get(agent_id)
    if not a or a.get("state", "active") != "active":
        return False
    if a.get("affiliation") != m.keel.get("entity_id"):
        return False
    if a.get("category") not in ("organization_agent", "founder_agent"):   # personal_agent, missing: no
        return False
    o = a.get("owner")
    return bool(o) and m.is_human(o)


def own_agent(m: SystemModel, founder: str, agent_id: str) -> bool:
    return bool(founder) and m.agents.get(agent_id, {}).get("owner") == founder


# ---------------------------------------------------------------------------- dependencies (§3.5)
def scoped_data_classes(m: SystemModel, definition: dict) -> set:
    return {m.collection_class(c) for c in scoped_collections(m, definition["scope"]["collections"])} - {None}


def dependencies(m: SystemModel, definition: dict, eligible_confirmers: list[str]) -> dict:
    """Every policy input used for impact, eligibility and authorization (N2)."""
    scope = definition["scope"]
    confirmers = sorted(eligible_confirmers)
    classes = scoped_data_classes(m, definition)
    delegate = definition["delegate"]
    holders = {a: {a} | m.actor_roles(a) for a in confirmers}
    rights = {}
    for r in m.decision_rights:
        if r.get("kind") in DIGEST_KINDS and any(h & set(r.get("holders", [])) for h in holders.values()):
            rights[str(r.get("id"))] = r
    grants = {}
    for g in m.grants.values():
        if "read" not in g.operations:
            continue
        if (g.actor in confirmers and set(g.data_classes) & classes) or g.actor == delegate:
            grants[g.id] = g.raw
    agent = m.agents.get(delegate, {})
    deps = {
        "classification": {
            "sensitivity_levels": list(m.sensitivity_levels),
            "high_impact_from": m.classification.get("high_impact_from"),
            "data_classes": {i: {"security_class": d.get("security_class")}
                             for i, d in sorted(m.data_class_records.items())}},
        "collection_set": sorted(m.collections),
        "collections": {c: {k: m.collections.get(c, {}).get(k) for k in
                            ("data_class", "security_class", "authoritative_source", "default_sensitivity",
                             "editing_authority")}
                        for c in scoped_collections(m, scope["collections"])},
        "governance_layer": sorted(m.governance_layer),
        "eligible_confirmers": confirmers,
        "authorizers": {a: {"roles": sorted(m.actor_roles(a)),
                            "principal_type": m.actors.get(a, {}).get("principal_type")} for a in confirmers},
        "decision_rights": rights,
        "grants": grants,
        "delegate": {"id": delegate, **{k: agent.get(k) for k in
                                        ("category", "owner", "affiliation", "state", "data_classes", "processors")}},
    }
    if scope.get("submitters") is not None:
        subs = {}
        for s in scope["submitters"]:
            rec = m.agents.get(s) or m.actors.get(s) or {}
            subs[s] = {"category": rec.get("category"), "owner": rec.get("owner"), "state": rec.get("state")}
        deps["submitters"] = subs
    return jsonable(deps)


# ---------------------------------------------------------------------------- digests (§3.5, V1)
TERMS_FIELDS = ("form", "record_version", "definition", "confidence", "generation", "impact", "impact_reasons",
                "effective_expires_at", "eligible_confirmers", "dependencies_sha256")


def terms_sha256(terms: dict) -> str:
    return digest({k: terms[k] for k in TERMS_FIELDS})


def record_sha256(record_id: str, terms: str) -> str:
    return digest({"id": record_id, "terms_sha256": terms})


def terms_of(rec: dict) -> dict:
    """The reviewed terms of a stored record (current generation)."""
    s = rec["server"]
    return {"form": rec["form"], "record_version": rec["record_version"], "definition": rec["definition"],
            "confidence": rec["confidence"], "generation": s["generation"], "impact": s["impact"],
            "impact_reasons": s["impact_reasons"], "effective_expires_at": s["effective_expires_at"],
            "eligible_confirmers": s["eligible_confirmers"], "dependencies_sha256": s["dependencies_sha256"]}


# ---------------------------------------------------------------------------- versions (§7.6)
def ko_object_metadata(meta: dict) -> dict:
    return {k: v for k, v in meta.items() if k not in KO_SERVER_KEYS}


def object_revision(revision: str | None, collection: str | None, sensitivity: str | None,
                    object_metadata: dict) -> str:
    return digest({"revision": revision, "collection": collection, "sensitivity": sensitivity,
                   "object_metadata": {k: v for k, v in (object_metadata or {}).items() if k not in KO_SERVER_KEYS}})


def ko_object_revision(meta: dict) -> str:
    return object_revision(meta.get("revision"), meta.get("collection"), meta.get("sensitivity"),
                           ko_object_metadata(meta))


def proposal_object_revision(meta: dict) -> str:
    return object_revision(meta.get("proposed_revision"), meta.get("collection"), meta.get("sensitivity"),
                           meta.get("object_metadata") or {})


# ---------------------------------------------------------------------------- time
def iso_seconds(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: str) -> datetime:
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
