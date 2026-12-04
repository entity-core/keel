# SPDX-License-Identifier: Apache-2.0
"""Keel part 2, Phase A: scoped delegations (design v3.1).

Delegation records, the shared acceptance gate (human and delegation routes), labels and trust, reversal and
budgets. Mixed into `Service`; the daily automation check lives in `automation.py`.
"""
from __future__ import annotations

import bisect
import copy
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import yaml

from .indexes import Indexes, principal_object, version_key
from .model import FIXED_CONFIDENCE, SystemModel
from .policy import (KNOWLEDGE_KINDS, digest, dependencies, eligible_delegate, impact_of, iso_seconds,
                     ko_object_revision, own_agent, parse_utc, proposal_object_revision, record_sha256,
                     scoped_collections, terms_of, terms_sha256)
from .util import KeelError, canonical_json, join_frontmatter, new_id, parse_ref, ref, sha256_hex, split_frontmatter
from .validation import DELEGABLE_KINDS, MAX_DEFINITION_BYTES, DelegationDefinition, DelegationDraft

HUMAN_ONLY_KINDS = {"decision", "system_change"}
UNDECIDED_STATES = ("proposed", "open", "deferred")
DEFAULT_DELEGATION_DAYS = 30
MAX_DELEGATION_DAYS = 90
# Budgets (design §7.7, C18)
DELEGATED_ATTEMPTS_PER_AGENT_PER_HOUR = 240
DELEGATED_ATTEMPTS_PER_SERVICE_PER_HOUR = 600
DELEGATED_ACCEPTS_PER_RECORD_PER_HOUR = 60
DELEGATED_ACCEPTS_PER_AGENT_PER_HOUR = 120
MAX_NONTERMINAL_DELEGATIONS = 50
BURST_FRACTION = 0.5
OVERSIGHT_MAX_AGE_SECONDS = 50 * 3600
DOWNSTREAM_BOUND = 100
REVERSAL_LIMIT = ("Reversal changes the Keel's canonical disposition, trust marker and retrieval eligibility from "
                  "now on. It cannot undo what a recipient already consumed, copied or acted on outside the Keel; "
                  "the downstream list shows who received the reversed version.")


@dataclass
class Authorization:
    """What disposition handlers consume (N3). The executor is never a founder impersonation."""
    route: str                                  # "human" | "delegation"   (Phase B: "rule")
    executor: dict
    authorizers: list[str]
    record: dict | None = None
    evidence: dict = field(default_factory=dict)
    ids: dict | None = None
    sensitivity_lowered: dict | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def delegation_ref(did: str) -> str:
    return ref("system", f"delegation/{did}")


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def dump_record(rec: dict) -> bytes:
    """YAML of a delegation record; never anchors/aliases (safe_yaml refuses them)."""
    return yaml.dump(rec, Dumper=_NoAliases, sort_keys=False, allow_unicode=True).encode()


class DelegationsMixin:
    # ================================================================== indexes
    def idx(self) -> Indexes:
        with self.store.write_lock():
            if self._indexes is None:
                self._indexes = Indexes()
            if self._indexes.refresh(self.store):
                # Only the index files whose records changed are rewritten (F3).
                for name, data in self._indexes.dirty_files().items():
                    path = self.store.derived / name
                    self.store.journal_path(path)
                    path.write_bytes(data)
            return self._indexes

    def reset_derived_caches(self) -> None:
        self._models = {}
        self._status_cache = None
        self._indexes = None
        self._reference_cache = None

    def reference_index(self, m: SystemModel) -> dict[str, list[str]]:
        """`ref -> referencing ko ids` (§9.5), maintained incrementally (F3): after the first build only the
        knowledge files changed between the cached head and the trusted head are re-parsed."""
        head = self.store.trusted_head()
        cache = self._reference_cache
        if cache and cache[0] == head:
            return cache[1]
        changed = None
        if cache and cache[0] and head:
            try:
                changed = [p for p in self.store.git("diff", "--name-only", cache[0], head, "--", "knowledge/")
                           .splitlines() if p.endswith(".md")]
            except RuntimeError:
                changed = None          # cached head unknown (e.g. after recovery): rebuild once
        if changed is None:
            by_kid: dict[str, list[str]] = {}
            out: dict[str, list[str]] = {}
            paths = sorted(p for p in m.files if p.startswith("knowledge/") and p.endswith(".md"))
        else:
            by_kid, out, paths = cache[2], cache[1], changed       # updated in place: O(changed objects)
        for path in paths:
            kid = path.removeprefix("knowledge/").removesuffix(".md")
            for r in by_kid.pop(kid, []):          # drop the object's previous references
                out[r].remove(kid)
                if not out[r]:
                    del out[r]
            data = m.files.get(path)
            if data is None:
                continue
            meta, _ = split_frontmatter(data.decode())
            refs = list(dict.fromkeys(r for r in list(meta.get("related_sources") or []) +
                                      ([meta["accepted_from"]] if meta.get("accepted_from") else [])
                                      if isinstance(r, str)))
            if refs:
                by_kid[kid] = refs
                for r in refs:
                    bisect.insort(out.setdefault(r, []), kid)
        if not cache or paths:
            with self.store.write_lock():
                path = self.store.derived / "reference-index.json"
                self.store.journal_path(path)
                path.write_bytes(canonical_json(out))
        self._reference_cache = (head, out, by_kid)
        return out

    # ================================================================== labels and trust (§8)
    def item_version(self, item: dict) -> dict:
        if item["kind"] == "original":
            return {"revision": item["sha256"], "object_revision": None}
        if item["kind"] == "knowledge":
            return {"revision": item["revision"], "object_revision": ko_object_revision(item["meta"])}
        return {"revision": item.get("revision"), "object_revision": proposal_object_revision(item["meta"])}

    def object_revision_of(self, item: dict) -> str | None:
        return None if item["kind"] == "original" else self.item_version(item)["object_revision"]

    def acceptance_entry(self, item: dict) -> dict | None:
        if item["kind"] == "original":
            return self.idx().current_entry(item["ref"])
        if item["kind"] == "knowledge":
            return self.idx().current_entry(item["ref"], self.item_version(item))
        return None

    def trust_origin(self, item: dict) -> str:
        """Service-authoritative content-trust label (Principle 28; design §8.2). Never read from client metadata."""
        if item["kind"] == "original":
            return item["meta"].get("origin") or "external_untrusted"
        if item["kind"] != "knowledge":
            return "external_untrusted"
        entry = self.acceptance_entry(item)
        if not entry or not entry.get("trust"):
            return "external_untrusted"
        trust = entry["trust"]
        version = trust.get("version") or {}
        current = self.item_version(item)
        if version.get("object_revision"):
            same = version["object_revision"] == current["object_revision"]
        else:   # legacy human acceptance: bound to the body revision
            same = version.get("revision") == current["revision"]
        return trust.get("origin", "external_untrusted") if same else "external_untrusted"

    def trust_block(self, item: dict) -> dict:
        entry = self.acceptance_entry(item) if item["kind"] in ("original", "knowledge") else None
        return {"origin": self.trust_origin(item),
                "basis_event_id": ((entry or {}).get("trust") or {}).get("basis_event_id")
                if item["kind"] == "knowledge" else None,
                "version": self.item_version(item)}

    def labels(self, m: SystemModel, item: dict) -> dict:
        """Provenance plus acceptance, reversal, automation and trust labels (spec §20.2, §20.6; design §8.3)."""
        meta = item["meta"]
        idx = self.idx()
        if item["kind"] == "original":
            prov = {"submitted_by": meta.get("received_by"), "source": meta.get("source"),
                    "received_time": meta.get("received_time"), "intake_package": meta.get("intake_package")}
        elif item["kind"] == "knowledge":
            raw = m.files.get(f"proposals/{parse_ref(meta['accepted_from'])[1]}.md") \
                if meta.get("accepted_from") else None
            from .service import _proposal_header
            head = _proposal_header(raw) if raw is not None else None
            pr = head[0] if head else {}
            prov = {"submitted_by": pr.get("author"), "source": None, "received_time": pr.get("created"),
                    "accepted_by": principal_object(meta.get("accepted_by")), "accepted_from": meta.get("accepted_from")}
        else:
            prov = {"submitted_by": meta.get("author"), "source": None, "received_time": meta.get("created")}
        entry = self.acceptance_entry(item)
        automation = None
        if item["kind"] == "proposal" or (item["kind"] == "original" and not entry):
            canonical = meta.get("target_ref") if item["kind"] == "proposal" else item["ref"]
            automation = idx.fallback.get(f"{canonical}|{version_key(self.item_version(item))}")
            if item["kind"] == "proposal" and meta.get("kind") == "item_acceptance":
                automation = idx.fallback.get(f"{canonical}|{meta.get('proposed_revision')}") or automation
        return {"provenance": prov,
                "acceptance": entry["acceptance"] if entry else None,
                "reversal": entry.get("reversal") if entry else None,
                "automation": automation,
                "trust": self.trust_block(item)}

    def short_label(self, item: dict) -> dict:
        """Content-free label fields for context receipts (§8.3)."""
        entry = self.acceptance_entry(item) if item["kind"] in ("original", "knowledge") else None
        acc = (entry or {}).get("acceptance") or {}
        return {"object_revision": self.object_revision_of(item), "status": item.get("status"),
                "route": acc.get("route"), "self_accepted": acc.get("self_accepted")}

    # ================================================================== definitions and candidates (§3, §4, §6.1)
    def _definition(self, m: SystemModel, raw, *, draft: bool) -> dict:
        from pydantic import ValidationError
        if not isinstance(raw, dict):
            raise KeelError(400, "invalid_request", "definition_required")
        if len(canonical_json(raw)) > MAX_DEFINITION_BYTES:
            raise KeelError(400, "invalid_request", "definition_too_large")
        outcomes = raw.get("outcomes")
        if isinstance(outcomes, list) and any(o not in ("accepted", "deferred") for o in outcomes):
            raise KeelError(422, "refused_by_policy", "outcome_not_delegable")      # D8
        try:
            d = (DelegationDraft if draft else DelegationDefinition).model_validate(raw).model_dump()
        except ValidationError as exc:
            raise KeelError(400, "invalid_request", "malformed_request") from exc
        scope = d["scope"]
        cols = scope["collections"]
        if cols != ["*"] and any(c not in m.collections for c in cols):
            raise KeelError(400, "unknown_collection")
        if any(k not in DELEGABLE_KINDS for k in scope["item_kinds"]):
            raise KeelError(400, "invalid_item_kind")
        if scope["max_sensitivity"] not in m.sensitivity_levels:
            raise KeelError(400, "unknown_sensitivity")
        if scope["submitters"] is not None and any(s not in m.agents and not m.is_human(s)
                                                   for s in scope["submitters"]):
            raise KeelError(400, "invalid_request", "unknown_actor")
        if d["delegate"] not in m.agents:
            raise KeelError(400, "invalid_request", "unknown_actor")
        if not eligible_delegate(m, d["delegate"]):
            raise KeelError(422, "refused_by_policy", "delegate_not_eligible")
        if d["expires_at"] is not None:
            try:
                exp = parse_utc(d["expires_at"])
            except (ValueError, TypeError) as exc:
                raise KeelError(400, "invalid_timestamp") from exc
            if "T" not in d["expires_at"] or (d["expires_at"][-1] != "Z" and "+" not in d["expires_at"][10:]
                                               and "-" not in d["expires_at"][10:]):
                raise KeelError(400, "timestamp_needs_offset")
            d["expires_at"] = iso_seconds(exp)
        return d

    def _editor_reason(self, m: SystemModel, actor: str, collection: str):
        col = m.collections.get(collection, {})
        if col.get("authoritative_source") != "entity_keel":
            return (422, "refused_by_policy", "external_authority_reference_only")
        if not ({actor} | m.actor_roles(actor)) & set(col.get("editing_authority", [])):
            return (403, "editing_authority_required", "editing_authority_required")
        return None

    def _read_grants(self, m: SystemModel, actor: str):
        return [g for g in m.grants_for(actor) if g.usable() and "read" in g.operations]

    def _confirmer_reason(self, m: SystemModel, actor: str, d: dict, impact: str):
        """§4.3 create/confirm requirements for one human, over the definition's scope; None when met."""
        if not m.is_human(actor) or actor not in m.governance_layer:
            return (403, "governance_member_required", "governance_member_required")
        if not m.has_right(actor, "grant_issue"):
            return (403, "decision_right_missing", "grant_issue_right_required")
        scope = d["scope"]
        cols = scoped_collections(m, scope["collections"])
        reads = self._read_grants(m, actor)
        for c in cols:
            if not m.has_right(actor, "accept", collection=c):
                return (403, "decision_right_missing", "accept_right_required")
            if not self.covering_grant(m, reads, c, scope["max_sensitivity"]):
                return (403, "outside_grant", "no_read_grant")
            if set(scope["item_kinds"]) & set(KNOWLEDGE_KINDS):
                why = self._editor_reason(m, actor, c)
                if why:
                    return why
            if own_agent(m, actor, d["delegate"]) and impact == "normal" and \
                    not m.has_right(actor, "delegate_own_agent", collection=c, max_impact="normal"):
                return (403, "decision_right_missing", "delegate_own_agent_right_required")
        return None

    def _require_confirmer(self, m, actor, d, impact):
        why = self._confirmer_reason(m, actor, d, impact)
        if why:
            raise KeelError(why[0], why[1], why[2])

    def _confirmer_cap(self, m: SystemModel, actor: str, d: dict):
        """Minimum over scoped collections of the latest expiry among the actor's covering read grants."""
        from .service import _iso
        cap, by = None, []
        reads = self._read_grants(m, actor)
        for c in scoped_collections(m, d["scope"]["collections"]):
            covering = [g for g in reads if self.covering_grant(m, [g], c, d["scope"]["max_sensitivity"])]
            if not covering:
                return _now(), []
            if any(not g.expires_at for g in covering):
                continue
            latest = max(covering, key=lambda g: parse_utc(_iso(g.expires_at)))
            exp = parse_utc(_iso(latest.expires_at))
            if cap is None or exp < cap:
                cap, by = exp, [{"grant": latest.id, "actor": actor}]
        return cap, by

    def _candidate(self, m: SystemModel, actor: str, d: dict, now: datetime, generation: int) -> tuple[dict, str]:
        exp = parse_utc(d["expires_at"])
        if exp <= now:
            raise KeelError(400, "expiry_in_past")
        if exp > now + timedelta(days=MAX_DELEGATION_DAYS):
            raise KeelError(422, "refused_by_policy", "delegation_expiry_exceeds_maximum")
        impact, reasons = impact_of(m, d["scope"]["collections"], d["scope"]["max_sensitivity"])
        self._require_confirmer(m, actor, d, impact)
        eligible = sorted({actor} | {a for a in m.governance_layer
                                     if self._confirmer_reason(m, a, d, impact) is None})
        deps = dependencies(m, d, eligible)
        cap, capped_by = self._confirmer_cap(m, actor, d)
        effective = min(exp, now + timedelta(days=MAX_DELEGATION_DAYS), *([cap] if cap else []))
        owner = m.agents.get(d["delegate"], {}).get("owner")
        relied = set()
        for r in m.rights_of(actor, "grant_issue"):
            relied.add(r.get("id"))
        for r in m.rights_of(actor, "accept"):
            relied.add(r.get("id"))
        if owner == actor:
            relied |= {r.get("id") for r in m.rights_of(actor, "delegate_own_agent")}
        server = {
            "generation": generation, "created_at": None, "created_by": None,
            "effective_expires_at": iso_seconds(effective),
            "expiry_capped_by": capped_by if cap is not None and cap < exp else [],
            "impact": impact, "impact_reasons": reasons, "eligible_confirmers": eligible,
            "dependencies": deps, "dependencies_sha256": digest(deps), "terms_sha256": None, "record_sha256": None,
            "own_agent_of": actor if owner == actor else None, "operationalizes": sorted(x for x in relied if x),
            "state": "awaiting_second" if impact == "high" else "active", "state_reason": None,
            "state_changed_at": None, "state_changed_by": None, "confirmations": [],
            "second_review": "required" if impact == "high" else "recommended", "pending_renewal": None,
            "lineage": {"previous_generations": []},
        }
        cand = {"form": "delegation", "record_version": 1, "definition": d, "confidence": dict(FIXED_CONFIDENCE),
                "server": server}
        server["terms_sha256"] = terms_sha256(terms_of(cand))
        return cand, server["terms_sha256"]

    def _require_lifecycle_actor(self, m: SystemModel, p, operation: str) -> None:
        self.require_human(p, operation)
        if p.actor_id not in m.governance_layer:
            raise KeelError(403, "governance_member_required")

    def _require_delegated_execution(self) -> None:
        if not self.settings.delegated_execution:
            raise KeelError(422, "refused_by_policy", "delegated_execution_disabled")

    def _nonterminal(self, m: SystemModel) -> list[dict]:
        return [r for r in m.delegations.values() if r["server"]["state"] != "ended"]

    # ================================================================== state (§3.6)
    def effective_state(self, m: SystemModel, rec: dict, now: datetime | None = None) -> str:
        s = rec["server"]
        now = now or _now()
        if s["state"] == "ended":
            return "ended"
        if s["state"] == "suspended":
            return "suspended"
        if now >= parse_utc(s["effective_expires_at"]):
            return "expired"
        if digest(dependencies(m, rec["definition"], s["eligible_confirmers"])) != s["dependencies_sha256"]:
            return "suspended"
        if impact_of(m, rec["definition"]["scope"]["collections"],
                     rec["definition"]["scope"]["max_sensitivity"])[0] != s["impact"]:
            return "suspended"
        if s["state"] in ("awaiting_second", "expired"):
            return s["state"]
        return "active"

    def _candidate_reproduces(self, m: SystemModel, rec: dict, cand: dict) -> bool:
        s = cand["server"]
        d = cand["definition"]
        return (digest(dependencies(m, d, s["eligible_confirmers"])) == s["dependencies_sha256"] and
                impact_of(m, d["scope"]["collections"], d["scope"]["max_sensitivity"])[0] == s["impact"])

    def counted_confirmations(self, m: SystemModel, rec: dict, rsha: str | None = None) -> list[str]:
        """§6.3: counted from authenticated events, unique human governance members, bound to the digest."""
        rsha = rsha or rec["server"]["record_sha256"]
        eligible = rec["server"]["eligible_confirmers"]
        pending = rec["server"].get("pending_renewal")
        if rsha != rec["server"]["record_sha256"]:
            if not pending or rsha != pending["record_sha256"]:
                return []               # only the current digest (or the pending renewal's) counts
            eligible = pending["candidate"]["server"]["eligible_confirmers"]
        out = []
        for c in self.idx().authority.get(rec["id"], {}).get("confirmations", []):
            a = c.get("actor_id")
            if c.get("record_sha256") != rsha or a in out:
                continue
            if not m.is_human(a) or a not in m.governance_layer or a not in eligible:
                continue
            out.append(a)
        return out

    def _generation_creator(self, rec: dict) -> str | None:
        for c in self.idx().authority.get(rec["id"], {}).get("confirmations", []):
            if c.get("record_sha256") == rec["server"]["record_sha256"] and \
                    c.get("type") in ("delegation_created", "delegation_renewed", "delegation_confirmed"):
                return c.get("actor_id")
        return (rec["server"].get("created_by") or {}).get("actor_id")

    def _own_agent_high_without_independent(self, m, rec, counted) -> bool:
        if rec["server"]["impact"] != "high":
            return False
        owner = m.agents.get(rec["definition"]["delegate"], {}).get("owner")
        return bool(counted) and all(a == owner for a in counted)

    def effective_until(self, m: SystemModel, rec: dict) -> str:
        until = parse_utc(rec["server"]["effective_expires_at"])
        for a in self.counted_confirmations(m, rec):
            cap, _ = self._confirmer_cap(m, a, rec["definition"])
            if cap is not None and cap < until:
                until = cap
        return iso_seconds(until)

    def delegation_view(self, m: SystemModel, rec: dict) -> dict:
        counted = self.counted_confirmations(m, rec)
        st = self.effective_state(m, rec)
        view = copy.deepcopy(rec)
        view["ref"] = delegation_ref(rec["id"])
        view["effective_state"] = st
        view["effective_until"] = self.effective_until(m, rec)
        view["counted_confirmations"] = counted
        second = rec["server"]["second_review"]
        view["second_review"] = second
        view["notice"] = "two_person_review_recommended" if len(counted) < 2 else None
        return view

    def delegation_agent_view(self, m: SystemModel, rec: dict) -> dict:
        """C-D4: what an agent runtime sees of a record naming its own definition (§4.3 "Read records").

        Only the definition, its state, expiry and effective_until, and the record's own generation. The
        `dependencies` block (founders' grants and decision rights, every collection id), confirmations and
        eligible confirmers stay with the founders' full view."""
        s = rec["server"]
        return {"id": rec["id"], "ref": delegation_ref(rec["id"]), "form": rec["form"],
                "definition": copy.deepcopy(rec["definition"]), "generation": s["generation"],
                "state": s["state"], "effective_state": self.effective_state(m, rec),
                "effective_expires_at": s["effective_expires_at"], "effective_until": self.effective_until(m, rec)}

    # ================================================================== lifecycle endpoints (§6)
    def delegation_preview(self, p, body: dict, rid: str) -> dict:
        from .validation import validate_request
        validate_request(body, "POST /v1/delegations/preview")
        m = self.model()
        self._require_lifecycle_actor(m, p, "delegation_preview")
        now = _now().replace(microsecond=0)
        d = self._definition(m, body.get("definition"), draft=True)
        if d["expires_at"] is None:
            d["expires_at"] = iso_seconds(now + timedelta(days=DEFAULT_DELEGATION_DAYS))
        cand, tsha = self._candidate(m, p.actor_id, d, now, 1)
        return self._preview_response(cand, tsha, None)

    @staticmethod
    def _preview_response(cand: dict, tsha: str, rsha: str | None) -> dict:
        s = cand["server"]
        out = {"candidate": cand, "candidate_sha256": tsha, "impact": s["impact"],
               "impact_reasons": s["impact_reasons"], "effective_expires_at": s["effective_expires_at"],
               "expiry_capped_by": s["expiry_capped_by"], "eligible_confirmers": s["eligible_confirmers"],
               "second_review": s["second_review"], "notice": "two_person_review_recommended",
               "own_agent_of": s["own_agent_of"]}
        if rsha:
            out["record_sha256"] = rsha
        return out

    def delegation_create(self, p, body: dict, rid: str, idem: str) -> dict:
        m = self.model()
        self._require_lifecycle_actor(m, p, "delegation_create")
        self._require_delegated_execution()
        if len(self._nonterminal(m)) >= MAX_NONTERMINAL_DELEGATIONS:
            raise KeelError(422, "refused_by_policy", "standing_authority_limit")
        raw = body.get("definition")
        if not isinstance(raw, dict) or raw.get("expires_at") is None:
            raise KeelError(400, "invalid_request", "expires_at_required")
        d = self._definition(m, raw, draft=False)
        now = _now()
        cand, tsha = self._candidate(m, p.actor_id, d, now, 1)
        if tsha != body.get("candidate_sha256"):
            raise KeelError(409, "conflict", "candidate_changed")       # nothing persisted
        did = new_id("dl")
        rsha = record_sha256(did, tsha)
        ev_id = new_id("ev")
        at = iso_seconds(now)
        actor = {"principal_type": "human", "actor_id": p.actor_id}
        owner = m.agents.get(d["delegate"], {}).get("owner")
        independent = owner != p.actor_id
        rec = {"id": did, **{k: cand[k] for k in ("form", "record_version", "definition", "confidence", "server")}}
        s = rec["server"]
        s.update(created_at=at, created_by=actor, record_sha256=rsha, state_changed_at=at, state_changed_by=actor,
                 confirmations=[{"actor_id": p.actor_id, "record_sha256": rsha, "generation": 1, "event_id": ev_id,
                                 "at": at, "independent_of_delegate": independent}])
        path, data = self._write_record(rec)
        SystemModel(dict(m.files, **{path: data}))
        dref = delegation_ref(did)
        with self.store.write_lock():
            head = self.store.commit({path: data}, f"delegation {did} created ({s['state']})\n\nrequest {rid}")
            ev, line = self.emit("delegation_created", p, rid, idem=idem, role="approver", event_id=ev_id,
                                 related=[dref], target_ref=dref, delegation_id=did, record_sha256=rsha,
                                 terms_sha256=tsha, generation=1, actor_id=p.actor_id,
                                 independent_of_delegate=independent, state=s["state"], request=body, commit=head)
        out = self.receipt(ev, [dref], s["state"], self._readback_request(line), rid)
        out["delegation"] = self.delegation_view(self.model(), rec)
        out.update(second_review=s["second_review"], notice="two_person_review_recommended")
        return out

    def _write_record(self, rec: dict) -> tuple[str, bytes]:
        path = f"system/delegations/{rec['id']}.yaml"
        return path, dump_record(rec)

    def delegation_confirm(self, p, did: str, body: dict, rid: str, idem: str) -> dict:
        m = self.model()
        self._require_lifecycle_actor(m, p, "delegation_confirm")
        self._require_delegated_execution()
        rec = m.delegations.get(did)
        if rec is None:
            raise KeelError(404, "not_found")
        rec = copy.deepcopy(rec)
        s = rec["server"]
        if s["state"] == "ended":
            raise KeelError(409, "conflict", "already_ended")
        pending = s.get("pending_renewal")
        gen = body.get("generation")
        if gen == s["generation"]:
            target, rsha, d, impact = "current", s["record_sha256"], rec["definition"], s["impact"]
            eligible = s["eligible_confirmers"]
            if self.effective_state(m, rec) not in ("awaiting_second", "active"):
                raise KeelError(409, "conflict", "record_changed")
        elif pending and gen == pending["generation"]:
            cand = pending["candidate"]
            target, rsha, d, impact = "pending", pending["record_sha256"], cand["definition"], cand["server"]["impact"]
            eligible = cand["server"]["eligible_confirmers"]
            if not self._candidate_reproduces(m, rec, cand):
                raise KeelError(409, "conflict", "record_changed")
        else:
            raise KeelError(409, "conflict", "record_changed")
        self._require_confirmer(m, p.actor_id, d, impact)
        if p.actor_id not in eligible:
            raise KeelError(422, "refused_by_policy", "confirmer_not_in_snapshot")
        counted = self.counted_confirmations(m, rec, rsha)
        if p.actor_id in counted or len(counted) >= 2:
            raise KeelError(409, "conflict", "already_confirmed")
        if body.get("expected_record_sha256") != rsha:
            raise KeelError(409, "conflict", "record_changed")
        owner = m.agents.get(d["delegate"], {}).get("owner")
        after = counted + [p.actor_id]
        if impact == "high" and len(after) >= 2 and all(a == owner for a in after):
            raise KeelError(422, "refused_by_policy", "independent_confirmer_required")
        now = iso_seconds(_now())
        ev_id = new_id("ev")
        conf = {"actor_id": p.actor_id, "record_sha256": rsha, "generation": gen, "event_id": ev_id, "at": now,
                "independent_of_delegate": owner != p.actor_id}
        actor = {"principal_type": "human", "actor_id": p.actor_id}
        required = self._required_confirmations(impact, pending if target == "pending" else None)
        if target == "current":
            s["confirmations"].append(conf)
            if owner == p.actor_id:
                s["own_agent_of"] = owner
            if s["state"] == "awaiting_second" and len(after) >= required:
                s.update(state="active", state_changed_at=now, state_changed_by=actor, state_reason=None)
            if len(after) >= 2:
                s["second_review"] = "complete"
        else:
            pending["confirmations"].append(conf)
            if len(after) >= required:
                self._swap_in(rec, pending, now, actor)
                if owner in after:
                    rec["server"]["own_agent_of"] = owner
        path, data = self._write_record(rec)
        SystemModel(dict(m.files, **{path: data}))
        dref = delegation_ref(did)
        with self.store.write_lock():
            head = self.store.commit({path: data}, f"delegation {did} confirmed (generation {gen})\n\nrequest {rid}")
            ev, line = self.emit("delegation_confirmed", p, rid, idem=idem, role="approver", event_id=ev_id,
                                 related=[dref], target_ref=dref, delegation_id=did, record_sha256=rsha,
                                 generation=gen, actor_id=p.actor_id, independent_of_delegate=owner != p.actor_id,
                                 state=rec["server"]["state"], request=body, commit=head)
        out = self.receipt(ev, [dref], rec["server"]["state"], self._readback_request(line), rid)
        out["delegation"] = self.delegation_view(self.model(), rec)
        return out

    def _swap_in(self, rec: dict, pending: dict, now: str, actor: dict) -> None:
        old = rec["server"]
        cand = copy.deepcopy(pending["candidate"])
        s = cand["server"]
        lineage = old["lineage"]["previous_generations"] + [
            {"generation": old["generation"], "record_sha256": old["record_sha256"], "ended_at": now}]
        s.update(created_at=old["created_at"], created_by=old["created_by"], record_sha256=pending["record_sha256"],
                 confirmations=pending["confirmations"], state="active", state_reason=None, state_changed_at=now,
                 state_changed_by=actor, pending_renewal=None, lineage={"previous_generations": lineage},
                 second_review="complete" if len(pending["confirmations"]) >= 2 else s["second_review"])
        rec["definition"] = cand["definition"]
        rec["server"] = s

    def _renew_candidate(self, m, p, rec, expires_at, now):
        d = copy.deepcopy(rec["definition"])
        d["expires_at"] = expires_at
        d = self._definition(m, d, draft=False)
        cand, tsha = self._candidate(m, p.actor_id, d, now, rec["server"]["generation"] + 1)
        if self._impact_decreased(rec, cand):
            # second_review is not part of the reviewed terms, so the candidate digest is unchanged.
            cand["server"]["second_review"] = "required"
        return cand, tsha

    @staticmethod
    def _impact_decreased(rec: dict, cand: dict) -> bool:
        """F2 / §5.3: the record's last confirmed generation was high impact and the renewal would be normal.

        Such a renewal or reactivation needs two distinct founders, like any impact downgrade (no single-member
        exemption): one founder renewing alone must not turn a two-founder record into a one-founder one."""
        return rec["server"]["impact"] == "high" and cand["server"]["impact"] == "normal"

    @staticmethod
    def _required_confirmations(impact: str, pending: dict | None = None) -> int:
        if pending and pending.get("required_confirmations"):
            return int(pending["required_confirmations"])
        return 2 if impact == "high" else 1

    def _renewable(self, m, rec) -> str:
        if rec["server"]["state"] == "ended":
            raise KeelError(409, "conflict", "already_ended")
        st = self.effective_state(m, rec)
        if st not in ("active", "expired", "suspended"):
            raise KeelError(409, "conflict", "awaiting_second_confirmation")
        return st

    def delegation_renew_preview(self, p, did: str, body: dict, rid: str) -> dict:
        from .validation import validate_request
        validate_request(body, f"POST /v1/delegations/{did}/renew/preview")
        m = self.model()
        self._require_lifecycle_actor(m, p, "delegation_renew_preview")
        rec = m.delegations.get(did)
        if rec is None:
            raise KeelError(404, "not_found")
        self._renewable(m, rec)
        now = _now().replace(microsecond=0)
        expires_at = body.get("expires_at") or iso_seconds(now + timedelta(days=DEFAULT_DELEGATION_DAYS))
        cand, tsha = self._renew_candidate(m, p, rec, expires_at, now)
        return self._preview_response(cand, tsha, record_sha256(did, tsha))

    def delegation_renew(self, p, did: str, body: dict, rid: str, idem: str) -> dict:
        m = self.model()
        self._require_lifecycle_actor(m, p, "delegation_renew")
        self._require_delegated_execution()
        rec = m.delegations.get(did)
        if rec is None:
            raise KeelError(404, "not_found")
        rec = copy.deepcopy(rec)
        st = self._renewable(m, rec)
        if len(self._nonterminal(m)) - 1 >= MAX_NONTERMINAL_DELEGATIONS:
            raise KeelError(422, "refused_by_policy", "standing_authority_limit")
        now = _now()
        cand, tsha = self._renew_candidate(m, p, rec, body.get("expires_at"), now)
        if tsha != body.get("candidate_sha256"):
            raise KeelError(409, "conflict", "candidate_changed")
        rsha = record_sha256(did, tsha)
        at = iso_seconds(now)
        actor = {"principal_type": "human", "actor_id": p.actor_id}
        owner = m.agents.get(rec["definition"]["delegate"], {}).get("owner")
        ev_id = new_id("ev")
        conf = {"actor_id": p.actor_id, "record_sha256": rsha, "generation": cand["server"]["generation"],
                "event_id": ev_id, "at": at, "independent_of_delegate": owner != p.actor_id}
        pending = {"candidate": cand, "generation": cand["server"]["generation"], "terms_sha256": tsha,
                   "record_sha256": rsha, "confirmations": [conf]}
        if self._impact_decreased(rec, cand):
            pending["required_confirmations"] = 2                 # impact downgrade: two founders (§5.3, F2)
            pending["reason"] = "impact_decreased"
            rec["server"]["pending_renewal"] = pending
        elif cand["server"]["impact"] == "normal":
            self._swap_in(rec, pending, at, actor)
            rec["server"]["second_review"] = "recommended"
        else:
            rec["server"]["pending_renewal"] = pending   # old terms continue only while effectively active (N6)
        path, data = self._write_record(rec)
        SystemModel(dict(m.files, **{path: data}))
        dref = delegation_ref(did)
        with self.store.write_lock():
            head = self.store.commit({path: data}, f"delegation {did} renewed (generation {pending['generation']})"
                                                   f"\n\nrequest {rid}")
            ev, line = self.emit("delegation_renewed", p, rid, idem=idem, role="approver", event_id=ev_id,
                                 related=[dref], target_ref=dref, delegation_id=did, record_sha256=rsha,
                                 terms_sha256=tsha, generation=pending["generation"], actor_id=p.actor_id,
                                 independent_of_delegate=owner != p.actor_id, previous_state=st,
                                 state=rec["server"]["state"], pending=rec["server"]["pending_renewal"] is not None,
                                 request=body, commit=head)
        out = self.receipt(ev, [dref], rec["server"]["state"], self._readback_request(line), rid)
        out["delegation"] = self.delegation_view(self.model(), rec)
        return out

    def delegation_end(self, p, did: str, rid: str, idem: str) -> dict:
        """Containment: any founder, immediate; exempt from budgets and health gates (§6.4)."""
        m = self.model()
        self._require_lifecycle_actor(m, p, "delegation_end")
        rec = m.delegations.get(did)
        if rec is None:
            raise KeelError(404, "not_found")
        if rec["server"]["state"] == "ended":
            raise KeelError(409, "conflict", "already_ended")
        rec = copy.deepcopy(rec)
        at = iso_seconds(_now())
        rec["server"].update(state="ended", state_reason="founder_ended", state_changed_at=at,
                             state_changed_by={"principal_type": "human", "actor_id": p.actor_id},
                             pending_renewal=None)
        path, data = self._write_record(rec)
        dref = delegation_ref(did)
        with self.store.write_lock():
            head = self.store.commit({path: data}, f"delegation {did} ended\n\nrequest {rid}")
            ev, line = self.emit("delegation_ended", p, rid, idem=idem, role="approver", related=[dref],
                                 target_ref=dref, delegation_id=did, state="ended", state_reason="founder_ended",
                                 request={"delegation_id": did}, commit=head)
        return self.receipt(ev, [dref], "ended", self._readback_request(line), rid)

    def delegation_list(self, p, rid: str) -> dict:
        m = self.model()
        if p.principal_type == "human":
            if p.actor_id not in m.governance_layer:
                raise KeelError(403, "governance_member_required")
            recs = list(m.delegations.values())
        else:
            recs = [r for r in m.delegations.values() if r["definition"]["delegate"] == p.agent_definition
                    and self.effective_state(m, r) == "active"]
        view = self.delegation_view if p.principal_type == "human" else self.delegation_agent_view
        return {"delegations": [view(m, r) for r in sorted(recs, key=lambda r: r["id"])],
                "request_id": rid}

    def delegation_get(self, p, did: str, rid: str) -> dict:
        m = self.model()
        rec = m.delegations.get(did)
        if rec is None:
            raise KeelError(404, "not_found")
        if p.principal_type == "human":
            if p.actor_id not in m.governance_layer:
                raise KeelError(404, "not_found")
        elif rec["definition"]["delegate"] != p.agent_definition or self.effective_state(m, rec) != "active":
            raise KeelError(404, "not_found")
        else:
            return dict(self.delegation_agent_view(m, rec), request_id=rid)
        return dict(self.delegation_view(m, rec), request_id=rid)

    # ================================================================== reconciliation (§5.4)
    def _reconcile_delegations(self, m_old: SystemModel, m_new: SystemModel, changes: dict,
                               extra_events: list) -> None:
        """Suspend dependent delegations in the same commit as the System-zone change that changed them."""
        now = iso_seconds(_now())
        for did, rec in sorted(m_new.delegations.items()):
            path = f"system/delegations/{did}.yaml"
            if path in changes:
                continue
            rec = copy.deepcopy(rec)
            s = rec["server"]
            if s["state"] == "ended":
                continue
            changed = False
            stale = (digest(dependencies(m_new, rec["definition"], s["eligible_confirmers"])) !=
                     s["dependencies_sha256"] or
                     impact_of(m_new, rec["definition"]["scope"]["collections"],
                               rec["definition"]["scope"]["max_sensitivity"])[0] != s["impact"])
            if stale and s["state"] != "suspended":
                s.update(state="suspended", state_reason="dependency_changed", state_changed_at=now,
                         state_changed_by={"principal_type": "service", "actor_id": "keel_service"},
                         pending_renewal=None)
                changed = True
            elif s.get("pending_renewal") and not self._candidate_reproduces(m_new, rec, s["pending_renewal"]["candidate"]):
                s["pending_renewal"] = None
                changed = True
            if changed:
                changes[path] = dump_record(rec)
                dref = delegation_ref(did)
                extra_events.append(("delegation_state_changed", {
                    "target_ref": dref, "related": [dref], "delegation_id": did, "state": s["state"],
                    "state_reason": s["state_reason"] if s["state"] == "suspended" else "pending_renewal_discarded"}))

    # ================================================================== the shared gate (§7)
    def identities(self, m: SystemModel, item: dict) -> dict:
        """§7.1: server-side identities of a target (submission, canonical, version)."""
        if item["kind"] == "original":
            subs = [principal_object(item["meta"].get("received_by"))]
            return {"kind": "original", "submission": item, "submission_is_proposal": False,
                    "canonical": item["ref"], "canonical_item": item,
                    "version": {"revision": item["sha256"], "object_revision": None},
                    "content_sha256": item["sha256"], "submitters": subs}
        meta = item["meta"]
        kind = meta.get("kind")
        base = {"kind": kind, "submission": item, "submission_is_proposal": True, "canonical": None,
                "canonical_item": None, "version": {"revision": meta.get("proposed_revision"), "object_revision": None},
                "content_sha256": item.get("sha256"),
                "submitters": [principal_object(meta.get("author"))]}
        if kind in KNOWLEDGE_KINDS:
            base["canonical"] = meta.get("target_ref")
            base["version"] = {"revision": meta.get("proposed_revision"),
                               "object_revision": proposal_object_revision(meta)}
            if kind == "knowledge_revision":
                ko = m.knowledge_objects().get(parse_ref(meta["target_ref"])[1])
                if ko:
                    base["canonical_item"] = {"kind": "knowledge", "ref": meta["target_ref"], "meta": ko[0],
                                              "collection": ko[0]["collection"],
                                              "sensitivity": ko[0].get("sensitivity"),
                                              "status": ko[0].get("status"), "revision": ko[0].get("revision")}
            if base["canonical_item"] is None:
                base["canonical_item"] = {"kind": "knowledge_new", "ref": meta.get("target_ref"), "meta": {},
                                          "collection": meta.get("collection"),
                                          "sensitivity": meta.get("sensitivity"), "status": None, "revision": None}
        elif kind == "item_acceptance":
            target = meta.get("target_ref") or ""
            if target.startswith("keel://originals/"):
                orig = self.resolve(m, target)
                base.update(canonical=target, canonical_item=orig, content_sha256=orig["sha256"],
                            version={"revision": orig["sha256"], "object_revision": None})
                base["submitters"].append(principal_object(orig["meta"].get("received_by")))
        return base

    @staticmethod
    def _subject(actor: dict | None) -> str | None:
        if not actor:
            return None
        return actor.get("actor_id") if actor.get("principal_type") == "human" else actor.get("agent_definition")

    def _lowering(self, m: SystemModel, ids: dict) -> dict | None:
        """D4: the three sensitivity-lowering cases; returns {from, to} or None."""
        kind = ids["kind"]
        if kind == "knowledge_revision":
            cur = ids["canonical_item"]
            new = ids["submission"]["sensitivity"]
            if cur.get("kind") == "knowledge" and m.sensitivity_rank(new) < m.sensitivity_rank(cur.get("sensitivity")):
                return {"from": cur.get("sensitivity"), "to": new}
            return None
        if kind in ("knowledge_new", "original", "item_acceptance"):
            tgt = ids["canonical_item"] if kind != "knowledge_new" else ids["submission"]
            default = m.collections.get(tgt["collection"], {}).get("default_sensitivity")
            if default is not None and m.sensitivity_rank(tgt["sensitivity"]) < m.sensitivity_rank(default):
                return {"from": default, "to": tgt["sensitivity"]}
        return None

    def effective_sensitivity(self, m: SystemModel, ids: dict) -> str | None:
        tgt = ids["canonical_item"]
        levels = [ids["submission"]["sensitivity"] if ids["kind"] in KNOWLEDGE_KINDS else tgt["sensitivity"],
                  m.collections.get(tgt["collection"], {}).get("default_sensitivity")]
        if ids["kind"] == "knowledge_revision" and tgt.get("kind") == "knowledge":
            levels.append(tgt.get("sensitivity"))
        return m.most_restrictive([lvl for lvl in levels if lvl is not None] or [None])

    def acceptance_gate(self, m: SystemModel, p, item: dict, body: dict) -> Authorization:
        ids = self.identities(m, item)
        if p.principal_type == "human":
            if body.get("delegation_id") is not None:
                raise KeelError(400, "invalid_request", "delegation_id_not_for_humans")
            return self.authorize_human(m, p, item, ids, body)
        did = body.get("delegation_id")
        if not did or not self.settings.delegated_execution:
            raise KeelError(422, "governance_requires_human", "accept_refused_for_agent_runtime")
        rec = m.delegations.get(did)
        if rec is None or rec["definition"]["delegate"] != p.agent_definition:
            raise KeelError(404, "not_found")                       # RA §5.7: unknown == not yours
        self._admit_attempt(p, rec)
        s = rec["server"]
        d = rec["definition"]
        sc = d["scope"]
        tgt = ids["canonical_item"]
        collection = (tgt or item).get("collection")

        def refuse(reason, status=422):
            self.record_fallback(p, rec, ids, item, reason)
            raise KeelError(status, "refused_by_policy" if status == 422 else "conflict", reason, _store=True)

        # 2. what may never be delegated
        if ids["kind"] in HUMAN_ONLY_KINDS or ids["kind"] not in sc["item_kinds"]:
            refuse("kind_not_delegable")
        if ids["kind"] == "item_acceptance" and not (ids["canonical"] or "").startswith("keel://originals/"):
            refuse("kind_not_delegable")
        if body.get("outcome") not in d["outcomes"]:
            refuse("outcome_not_delegable")                          # D8
        if tgt.get("kind") == "original" and tgt["meta"].get("intake_package"):
            refuse("intake_package_excluded")                        # D10
        if m.collections.get(collection, {}).get("authoritative_source") != "entity_keel":
            refuse("external_authority_human_only")
        # 3. submission state and human precedence (B1)
        idx = self.idx()
        if ids["submission_is_proposal"]:
            pmeta = ids["submission"]["meta"]
            if pmeta.get("state") not in UNDECIDED_STATES:
                refuse("already_disposed")
            prop = idx.proposals.get(ids["submission"]["ref"])
            if self._human_decided(pmeta) or (prop and prop.get("human")):
                refuse("human_disposition_on_record")
        if ids["kind"] in ("original", "item_acceptance"):
            entry = idx.current_entry(ids["canonical"])
            acc = (entry or {}).get("acceptance") or {}
            if acc.get("route") == "human":
                refuse("human_disposition_on_record")
            if acc.get("status") == "accepted":
                refuse("already_disposed")
        if self.fire_key(rec, ids) in idx.fire:                     # final per generation, object, version (V4)
            refuse("already_fired", 409)
        if f"content:{ids['content_sha256']}" in idx.overrides:
            refuse("human_override_on_record")                      # §10.4
        if body.get("target_revision") != ids["version"]["revision"]:
            refuse("revision_mismatch", 409)
        if ids["kind"] == "knowledge_revision":
            pmeta = ids["submission"]["meta"]
            if pmeta.get("base_object_revision") is None:
                refuse("full_base_revision_required")               # §7.6
            if tgt.get("kind") != "knowledge" or ko_object_revision(tgt["meta"]) != pmeta["base_object_revision"]:
                refuse("stale_base_revision", 409)
        # 4. record state, record-wide impact, confirmations
        st = self.effective_state(m, rec)
        if st != "active":
            refuse(f"record_{st}")
        if not self.oversight_healthy():
            refuse("oversight_unavailable")                         # §11.4
        counted = self.counted_confirmations(m, rec)
        if len(counted) < (2 if s["impact"] == "high" else 1):
            refuse("awaiting_second_confirmation")
        if self._own_agent_high_without_independent(m, rec, counted):
            refuse("no_independent_confirmer")
        # 5. exact scope on authenticated fields (P28)
        eff = self.effective_sensitivity(m, ids)
        if self._lowering(m, ids):
            refuse("sensitivity_lowering_requires_human")           # D4
        if sc["collections"] != ["*"] and collection not in sc["collections"]:
            refuse("outside_scope_collection")
        if m.sensitivity_rank(eff) > m.sensitivity_rank(sc["max_sensitivity"]):
            refuse("outside_scope_sensitivity")
        subjects = [self._subject(x) for x in ids["submitters"]]
        if sc["submitters"] is not None and any(sj not in sc["submitters"] for sj in subjects):
            refuse("outside_scope_submitter")
        target_impact = impact_of(m, [collection], eff)[0]
        if target_impact == "high" and s["impact"] != "high":
            refuse("impact_exceeds_record")
        # 6. delegate
        if not eligible_delegate(m, p.agent_definition):
            refuse("delegate_not_eligible")
        if not self.covering_grant(m, self.grants_for(m, p, "read"), collection, eff):
            refuse("delegate_read_coverage_missing")
        # 7. containment: every counted authorizer, now
        for actor in counted:
            why = self.authorizer_covers(m, rec, actor, collection, ids["kind"], eff)
            if why:
                refuse(why)
        # 8. effect budgets
        budget = self._admit_effect(p, rec)
        if budget is None:
            refuse("budget_exhausted")
        executor = principal_object(p.actors("executor")[0])
        return Authorization("delegation", executor=executor, authorizers=counted, record=rec, ids=ids,
                             evidence={"eff": eff, "impact": target_impact, "budget": budget,
                                       "collection": collection})

    def authorize_human(self, m: SystemModel, p, item: dict, ids: dict, body: dict) -> Authorization:
        """§7.3: the right checks formerly inside the handlers, in one place."""
        kind = ids["kind"]
        meta = item["meta"]
        outcome = body.get("outcome")
        if kind == "original":
            self.require_right(m, p, "accept", collection=item["collection"])
        elif kind in KNOWLEDGE_KINDS:
            self.require_right(m, p, "accept", collection=meta["collection"])
            if outcome == "accepted":
                self.require_editor(m, p, meta["collection"])
        elif kind == "item_acceptance":
            self.require_right(m, p, "accept", collection=meta["collection"])
        elif kind == "decision":
            self.require_right(m, p, "accept", collection=meta["collection"],
                               decision_type=meta["decision"]["decision_type"])
        elif kind == "system_change":
            sys_kind = meta["target_ref"].removeprefix("keel://system/").partition("/")[0]
            self.require_right(m, p, "grant_issue" if sys_kind == "grant" else "system")
        lowered = None
        if outcome == "accepted" and kind in ("original", "knowledge_new", "knowledge_revision", "item_acceptance") \
                and ids.get("canonical_item"):
            lowered = self._lowering(m, ids)
            if lowered:
                ack = body.get("sensitivity_change")
                if not isinstance(ack, dict) or ack.get("from") != lowered["from"] or ack.get("to") != lowered["to"]:
                    raise KeelError(409, "conflict", "sensitivity_lowering_requires_explicit_approval")
        return Authorization("human", executor={"principal_type": "human", "actor_id": p.actor_id},
                             authorizers=[p.actor_id], record=None, ids=ids, sensitivity_lowered=lowered)

    @staticmethod
    def _human_decided(meta: dict) -> bool:
        d = meta.get("decided_by")
        if isinstance(d, str):
            return True
        return isinstance(d, dict) and d.get("principal_type") == "human"

    def authorizer_covers(self, m: SystemModel, rec: dict, actor: str, collection: str, kind: str, eff) -> str | None:
        if not m.is_human(actor) or actor not in m.governance_layer:
            return "authorizer_not_governance_member"
        if not m.has_right(actor, "grant_issue"):
            return "authorizer_grant_issue_right_missing"
        if not m.has_right(actor, "accept", collection=collection):
            return "authorizer_accept_right_missing"
        if not self.covering_grant(m, self._read_grants(m, actor), collection, eff):
            return "authorizer_read_coverage_missing"
        if kind in KNOWLEDGE_KINDS and self._editor_reason(m, actor, collection):
            return "authorizer_editing_authority_missing"
        if own_agent(m, actor, rec["definition"]["delegate"]) and rec["server"]["impact"] == "normal" and \
                not m.has_right(actor, "delegate_own_agent", collection=collection, max_impact="normal"):
            return "authorizer_own_agent_right_missing"
        return None

    @staticmethod
    def fire_key(rec: dict, ids: dict) -> str:
        s = rec["server"]
        version = ids["version"]
        return sha256_hex(f"{rec['id']}|{s['generation']}|{s['record_sha256']}|{ids['canonical']}|"
                          f"{version.get('revision')}|{version.get('object_revision')}".encode())

    # ================================================================== fallback and budgets (§7.5, §7.7)
    def record_fallback(self, p, rec: dict, ids: dict, item: dict, reason: str) -> None:
        version = ids["version"]
        canonical = ids["canonical"]
        key = sha256_hex(f"{rec['id']}|{rec['server']['generation']}|{canonical}|{version_key(version)}|{reason}"
                         .encode())
        if key in self.idx().fallback_keys:
            return
        tgt = ids.get("canonical_item") or item
        self.emit("delegation_fallback", p, None, role="executor", collection=tgt.get("collection"),
                  sensitivity=tgt.get("sensitivity"), related=[item["ref"]], dedup_key=key,
                  delegation_ref=delegation_ref(rec["id"]), generation=rec["server"]["generation"],
                  canonical_ref=canonical, submission_ref=item["ref"], version=version, reason=reason)

    def _alert(self, key: str, count: int, budget: int, record_ref: str | None = None, agent: str | None = None):
        hour = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H")
        dedup = f"{key}|{hour}"
        if dedup in self.idx().alerts:
            return
        window = {"from": hour + ":00:00Z", "to": (datetime.strptime(hour, "%Y-%m-%dT%H").replace(tzinfo=timezone.utc)
                                                     + timedelta(hours=1)).strftime("%Y-%m-%dT%H:00:00Z")}
        alert_id = new_id("al")
        self.emit("automation_burst_detected", None, None, dedup_key=dedup, alert_id=alert_id, key=key,
                  window=window, count=count, budget=budget, record_ref=record_ref, agent=agent)
        self.incident("automation_burst", None, None, alert_id=alert_id, key=key, count=count, budget=budget)

    def _admit_attempt(self, p, rec: dict) -> None:
        now = time.monotonic()
        qs = [(f"agent:{p.agent_definition}", self._attempts.setdefault(p.agent_definition, deque()),
               DELEGATED_ATTEMPTS_PER_AGENT_PER_HOUR),
              ("service", self._attempts.setdefault("__service__", deque()), DELEGATED_ATTEMPTS_PER_SERVICE_PER_HOUR)]
        for key, q, budget in qs:
            while q and q[0] < now - 3600:
                q.popleft()
            if len(q) >= budget:
                self._alert(f"attempts:{key}", len(q), budget, delegation_ref(rec["id"]), p.agent_definition)
                raise KeelError(429, "rate_limited", "delegated_attempt_budget_exhausted", _store=True)
        for _, q, _ in qs:
            q.append(now)

    def _effect_counts(self, rec: dict, agent: str) -> tuple[int, int]:
        """Trailing-hour accepted fires per record and per agent, from the bounded window (§7.7, F3)."""
        return self.idx().effect_counts(delegation_ref(rec["id"]), agent)

    def _admit_effect(self, p, rec: dict) -> dict | None:
        r, a = self._effect_counts(rec, p.agent_definition)
        dref = delegation_ref(rec["id"])
        if r >= DELEGATED_ACCEPTS_PER_RECORD_PER_HOUR:
            self._alert(f"record:{rec['id']}", r, DELEGATED_ACCEPTS_PER_RECORD_PER_HOUR, dref, p.agent_definition)
            return None
        if a >= DELEGATED_ACCEPTS_PER_AGENT_PER_HOUR:
            self._alert(f"agent:{p.agent_definition}", a, DELEGATED_ACCEPTS_PER_AGENT_PER_HOUR, dref,
                        p.agent_definition)
            return None
        return {"record_hour": r, "agent_hour": a}

    def _after_effect(self, p, rec: dict, budget: dict, outcome: str) -> None:
        if outcome != "accepted":
            return
        r, a = budget["record_hour"] + 1, budget["agent_hour"] + 1
        dref = delegation_ref(rec["id"])
        if r >= DELEGATED_ACCEPTS_PER_RECORD_PER_HOUR * BURST_FRACTION:
            self._alert(f"record:{rec['id']}", r, DELEGATED_ACCEPTS_PER_RECORD_PER_HOUR, dref, p.agent_definition)
        if a >= DELEGATED_ACCEPTS_PER_AGENT_PER_HOUR * BURST_FRACTION:
            self._alert(f"agent:{p.agent_definition}", a, DELEGATED_ACCEPTS_PER_AGENT_PER_HOUR, dref,
                        p.agent_definition)

    def oversight_healthy(self) -> bool:
        import json as _json
        path = self.store.derived / "health.json"
        health = _json.loads(path.read_text()) if path.exists() else {}
        h = health.get("standing_authority")
        if h is not None:
            return h.get("healthy") is True and time.time() - h.get("checked_epoch", 0) < OVERSIGHT_MAX_AGE_SECONDS
        first = self.idx().first_delegation_time
        if first is None:
            return True
        return (_now() - parse_utc(first)).total_seconds() < OVERSIGHT_MAX_AGE_SECONDS

    # ================================================================== labels written by dispositions (§8.1, §9.2)
    def review_relation(self, m: SystemModel, authz: Authorization, submitters: list[dict]) -> tuple[bool, str]:
        if authz.route == "human":
            return False, "human_review"
        delegate = authz.executor.get("agent_definition")
        subs = [s for s in submitters if s]
        same_def = any(s.get("agent_definition") == delegate for s in subs)
        if same_def:
            return True, "same_agent_definition"
        owner = m.agents.get(delegate, {}).get("owner")
        for s in subs:
            sub_owner = s.get("actor_id") if s.get("principal_type") == "human" else \
                m.agents.get(s.get("agent_definition"), {}).get("owner")
            if owner and sub_owner == owner:
                return False, "same_recorded_owner"
        return False, "distinct_recorded_owners"

    @staticmethod
    def authenticated_submitter(ids: dict) -> dict | None:
        """C-D5: the one submitter named by both `acceptance.submitted_by` (§8.1) and `automation.submitter`
        (§9.2). §7.1: for item_acceptance the submitter is the underlying original's `received_by`; the proposal
        author is the submission's author. Every other kind has a single authenticated submitter."""
        subs = ids["submitters"]
        return subs[-1] if ids["kind"] == "item_acceptance" else subs[0]

    def build_acceptance(self, m: SystemModel, authz: Authorization, ids: dict, outcome: str, ev_id: str) -> dict:
        rec = authz.record
        self_acc, relation = self.review_relation(m, authz, ids["submitters"])
        via = None
        if authz.route == "delegation":
            via = {"delegation": rec["id"], "generation": rec["server"]["generation"],
                   "record_sha256": rec["server"]["record_sha256"], "confirmations": list(authz.authorizers),
                   "delegated_by": self._generation_creator(rec), "scope_ref": rec["definition"].get("scope_ref")}
        return {"status": outcome, "route": authz.route, "event_id": ev_id, "version": dict(ids["version"]),
                "accepted_by": authz.executor, "accepted_via": via,
                "submitted_by": self.authenticated_submitter(ids),
                "self_accepted": self_acc, "review_relation": relation,
                "second_review": rec["server"]["second_review"] if rec else "n/a",
                "history": self.idx().history(ids["canonical"]) if ids.get("canonical") else []}

    def build_automation(self, m: SystemModel, authz: Authorization, ids: dict, outcome: str,
                         before: dict) -> dict | None:
        if authz.route != "delegation":
            return None
        rec = authz.record
        idx = self.idx()
        path = f"system/delegations/{rec['id']}.yaml"
        commit = self.store.git("log", "-1", "--format=%H", self.store.trusted_head(), "--", path).strip()
        confs = [{"actor_id": c["actor_id"], "event_id": c["event_id"]}
                 for c in idx.authority.get(rec["id"], {}).get("confirmations", [])
                 if c.get("record_sha256") == rec["server"]["record_sha256"] and c["actor_id"] in authz.authorizers]
        created = next((c["event_id"] for c in idx.authority.get(rec["id"], {}).get("confirmations", [])
                        if c.get("record_sha256") == rec["server"]["record_sha256"]), None)
        received = idx.received.get(ids["submission"]["ref"])
        return {"form": "delegation", "record_ref": delegation_ref(rec["id"]), "generation": rec["server"]["generation"],
                "record_sha256": rec["server"]["record_sha256"], "record_commit": commit, "confirmations": confs,
                "submitter": self.authenticated_submitter(ids), "executor": authz.executor,
                "effective_scope": {"collection": authz.evidence["collection"], "kind": ids["kind"],
                                    "sensitivity": authz.evidence["eff"], "impact": authz.evidence["impact"]},
                "before": before, "after": {"status": outcome, **ids["version"]},
                "causal_event_ids": [x for x in (received, created) if x],
                "fire_key": self.fire_key(rec, ids), "budget": authz.evidence["budget"]}

    def emit_fire(self, p, authz: Authorization, ids: dict, outcome: str, ev: dict) -> None:
        if authz.route != "delegation":
            return
        rec = authz.record
        self.emit("delegation_applied", p, ev.get("request_id"), role="executor",
                  collection=ev.get("collection"), sensitivity=ev.get("sensitivity"),
                  related=[ids["canonical"]] if ids["kind"] != "knowledge_new" else list(ev.get("related_objects", [])),
                  disposition_event_id=ev["event_id"], fire_key=self.fire_key(rec, ids),
                  record_ref=delegation_ref(rec["id"]), canonical_ref=ids["canonical"], outcome=outcome,
                  agent=p.agent_definition, generation=rec["server"]["generation"])
        self._after_effect(p, rec, authz.evidence["budget"], outcome)

    def disposition_fields(self, m, authz: Authorization, ids: dict, outcome: str, ev_id: str, before: dict) -> dict:
        return {"acceptance": self.build_acceptance(m, authz, ids, outcome, ev_id),
                "automation": self.build_automation(m, authz, ids, outcome, before),
                "disposition_kind": ids["kind"], "content_sha256": ids["content_sha256"],
                "object_revision": ids["version"].get("object_revision"),
                "sensitivity_lowered": authz.sensitivity_lowered}

    def trust_after(self, ids: dict, outcome: str, route: str, ev_id: str, prior: dict | None) -> dict:
        if outcome == "accepted":
            human = route == "human"
            return {"origin": "internal" if human else "external_untrusted",
                    "basis_event_id": ev_id if human else None, "version": dict(ids["version"])}
        return copy.deepcopy(prior) if prior else {"origin": "external_untrusted", "basis_event_id": None,
                                                    "version": dict(ids["version"])}

    # ================================================================== reversal (§10)
    def reversal(self, p, body: dict, rid: str, idem: str) -> dict:
        self.require_human(p, "reversal")
        m = self.model()
        if p.actor_id not in m.governance_layer:
            raise KeelError(403, "governance_member_required")
        target, outcome = body.get("target_ref"), body.get("outcome")
        idx = self.idx()
        item = self.resolve(m, target)
        if item["kind"] not in ("original", "knowledge"):
            raise KeelError(400, "invalid_request", "reversal_targets_a_canonical_object")
        entry = self.acceptance_entry(item)
        acc = (entry or {}).get("acceptance") or {}
        if acc.get("event_id") != body.get("acceptance_event_id"):
            raise KeelError(409, "conflict", "acceptance_changed")
        if acc.get("route") not in ("delegation",) or acc.get("status") != "accepted":
            raise KeelError(422, "refused_by_policy", "not_an_automation_acceptance")
        current_version = self.item_version(item)
        current_rev = current_version["object_revision"] or current_version["revision"]
        if body.get("target_object_revision") != current_rev:
            raise KeelError(409, "conflict", "later_revision_exists")
        meta_ev = idx.event_meta.get(acc["event_id"], {})
        kind = meta_ev.get("kind") or ("original" if item["kind"] == "original" else "knowledge_new")
        collection = item["collection"]
        # restored state
        restored_item, restored_entry = None, None
        if kind == "knowledge_revision":
            parent = self.store.git("rev-parse", meta_ev["commit"] + "^").strip()
            prev = self.store.snapshot(parent).get(f"knowledge/{item['id']}.md")
            self.store.snapshot()   # keep the trusted-head snapshot cached
            if prev is None:
                raise KeelError(409, "conflict", "later_revision_exists")
            pmeta, pbody = split_frontmatter(prev.decode())
            restored_item = {"kind": "knowledge", "ref": item["ref"], "id": item["id"], "meta": pmeta,
                             "collection": pmeta["collection"], "sensitivity": pmeta.get("sensitivity"),
                             "status": pmeta.get("status"), "revision": pmeta.get("revision"), "body": pbody}
            restored_entry = idx.entries.get(pmeta.get("accepted_event"))
            restored_sensitivity = pmeta.get("sensitivity")
        else:
            restored_sensitivity = item["sensitivity"]
        # 4. current policy for both states
        self.require_right(m, p, "accept", collection=collection)
        reads = self.grants_for(m, p, "read")
        for sens in (item["sensitivity"], restored_sensitivity):
            if not self.covering_grant(m, reads, collection, sens):
                raise KeelError(403, "outside_grant", "no_read_grant")
        if item["kind"] == "knowledge":
            self.require_editor(m, p, collection)
        floor = m.most_restrictive([x for x in (m.collections.get(collection, {}).get("default_sensitivity"),
                                                item["sensitivity"]) if x])
        lowered = None
        if floor and m.sensitivity_rank(restored_sensitivity) < m.sensitivity_rank(floor):
            lowered = {"from": floor, "to": restored_sensitivity}
            ack = body.get("sensitivity_change") or {}
            if ack.get("from") != lowered["from"] or ack.get("to") != lowered["to"]:
                raise KeelError(409, "conflict", "sensitivity_lowering_requires_explicit_approval")
        # downstream (bounded, O(index lookup))
        removed_key = current_version["object_revision"] or current_version["revision"]
        disclosed = idx.disclosure.get(f"{item['ref']}@{removed_key}", {"count": 0, "recipients": []})
        stale = self.reference_index(m).get(item["ref"], [])
        downstream = {"context_receipts": disclosed["count"], "recipients": disclosed["recipients"][:DOWNSTREAM_BOUND],
                      "stale_candidates": [ref("knowledge", k) for k in stale][:DOWNSTREAM_BOUND],
                      "truncated": len(disclosed["recipients"]) > DOWNSTREAM_BOUND or len(stale) > DOWNSTREAM_BOUND}
        content_sha = meta_ev.get("content_sha256") or item["sha256"]
        removed = {"event_id": acc["event_id"], "route": acc["route"], "version": acc.get("version"),
                   "delegation_ref": meta_ev.get("delegation_ref"), "generation": meta_ev.get("generation")}
        human = {"principal_type": "human", "actor_id": p.actor_id}
        disp_id, rev_id = new_id("ev"), new_id("ev")
        block = {"event_id": rev_id, "by": p.actor_id, "outcome": outcome, "removed_event_id": acc["event_id"]}
        disp_label = {"status": outcome, "route": "human", "event_id": disp_id, "version": acc.get("version"),
                      "accepted_by": human, "accepted_via": None, "submitted_by": acc.get("submitted_by"),
                      "self_accepted": False, "review_relation": "human_review", "second_review": "n/a",
                      "history": idx.history(item["ref"])}
        changes: dict = {}
        if kind == "knowledge_new":
            meta = dict(item["meta"], status=outcome, acceptance=disp_label, reversal=block, automation=None,
                        trust=copy.deepcopy(entry.get("trust")))
            changes[f"knowledge/{item['id']}.md"] = join_frontmatter(meta, item["body"]).encode()
            restored = {"status": outcome, "version": None, "acceptance_event_id": None,
                        "trust_origin": (entry.get("trust") or {}).get("origin", "external_untrusted")}
        elif kind == "knowledge_revision":
            racc = (restored_entry or {}).get("acceptance")
            rtrust = (restored_entry or {}).get("trust")
            meta = dict(restored_item["meta"], acceptance=racc, reversal=block, automation=None, trust=rtrust)
            changes[f"knowledge/{item['id']}.md"] = join_frontmatter(meta, restored_item["body"]).encode()
            rversion = self.item_version(restored_item)
            restored = {"status": "accepted", "version": rversion,
                        "acceptance_event_id": restored_item["meta"].get("accepted_event"),
                        "trust_origin": self.trust_origin_from(restored_entry, rversion)}
        else:
            restored = {"status": outcome, "version": None, "acceptance_event_id": None,
                        "trust_origin": item["meta"].get("origin") or "external_untrusted"}
        proposal_ref = meta_ev.get("proposal_ref")
        if kind in ("knowledge_revision", "item_acceptance") and proposal_ref:
            pid = parse_ref(proposal_ref)[1]
            praw = m.files.get(f"proposals/{pid}.md")
            if praw is not None:
                pm, pb = split_frontmatter(praw.decode())
                pm["reversed_by"] = rev_id
                changes[f"proposals/{pid}.md"] = join_frontmatter(pm, pb).encode()
        disp_target = proposal_ref if kind == "knowledge_revision" else item["ref"]
        r_sens = restored_sensitivity
        with self.store.write_lock():
            head = self.store.commit(changes, f"reversal of {acc['event_id']} on {item['ref']}\n\nrequest {rid}") \
                if changes else self.store.trusted_head()
            disp, _ = self.emit(f"item_{outcome}", p, rid, role="approver", event_id=disp_id,
                                collection=collection, sensitivity=item["sensitivity"],
                                related=[x for x in (item["ref"], proposal_ref) if x], target_ref=disp_target,
                                proposal_ref=proposal_ref if kind == "item_acceptance" else
                                (proposal_ref if kind == "knowledge_revision" else None),
                                target_revision=(acc.get("version") or {}).get("revision"),
                                reversal_of=acc["event_id"], acceptance=disp_label, automation=None,
                                disposition_kind=kind, content_sha256=content_sha, reason=body.get("reason"),
                                commit=head if changes else None)
            ev, line = self.emit("state_reverted", p, rid, idem=idem, role="approver", event_id=rev_id,
                                 collection=collection, sensitivity=r_sens, related=[item["ref"]],
                                 target_ref=item["ref"], target_object_ids=[item["ref"]],
                                 target_event_ids=[acc["event_id"]], removed=removed, restored=restored,
                                 outcome=outcome,
                                 reason_code="founder_reversal", reason=body.get("reason"),
                                 reversion_scope="canonical_disposition", replacement_event_id=disp["event_id"],
                                 override_keys=[f"content:{content_sha}"], sensitivity_lowered=lowered,
                                 downstream=downstream,
                                 projection_instructions=["exclude_from_current_state" if kind != "knowledge_revision"
                                                          else "restore_previous_revision", "refresh_indexes"],
                                 limit=REVERSAL_LIMIT, request=body, commit=head if changes else None)
        out = self.receipt(ev, [item["ref"]], f"reverted_{outcome}", self._readback_request(line), rid)
        m2 = self.model()
        current = self.resolve(m2, item["ref"])
        out.update(acceptance=self.labels(m2, current)["acceptance"], replacement_event_id=disp["event_id"],
                   versions=[{"ref": item["ref"], **self.item_version(current)}], downstream=downstream,
                   limit=REVERSAL_LIMIT)
        return out

    @staticmethod
    def trust_origin_from(entry: dict | None, version: dict) -> str:
        trust = (entry or {}).get("trust") or {}
        v = trust.get("version") or {}
        same = (v.get("object_revision") == version.get("object_revision")) if v.get("object_revision") else \
            v.get("revision") == version.get("revision")
        return trust.get("origin", "external_untrusted") if same else "external_untrusted"
