# SPDX-License-Identifier: Apache-2.0
"""Derived indexes of Phase A (design §9.5), rebuilt incrementally from authenticated logs alone.

Each index follows the status-index pattern: verify, extend from new verified records, write under
`derived/`. Deleting `derived/` and restarting reproduces every label, state, trust marker and counter.
"""
from __future__ import annotations

import bisect
import copy
import json
from datetime import datetime, timedelta, timezone

from .util import KeelError, canonical_json

OUTCOME_OF = {"item_accepted": "accepted", "item_rejected": "rejected", "item_deferred": "deferred",
              "item_conflicted": "conflicted"}
INDEX_FILES = ("acceptance-index.json", "proposal-index.json", "authority-index.json", "fire-index.json",
               "fallback-index.json", "override-registry.json", "disclosure-index.json")
DISCLOSURE_KEEP = 100
EFFECT_WINDOW_SECONDS = 3600
# Which persisted index file each kind of record touches; only those files are rewritten (F3).
FILE_OF = {"acceptance": "acceptance-index.json", "proposals": "proposal-index.json",
           "authority": "authority-index.json", "fire": "fire-index.json", "fallback": "fallback-index.json",
           "overrides": "override-registry.json", "disclosure": "disclosure-index.json"}


def _epoch(value: str | None) -> float | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def principal_object(value) -> dict | None:
    """Legacy reads: a string decider is a human actor id."""
    if value is None:
        return None
    if isinstance(value, str):
        return {"principal_type": "human", "actor_id": value}
    if isinstance(value, list):
        value = value[0] if value else None
        return principal_object(value)
    return {k: v for k, v in value.items() if k != "role"}


def is_canonical(target: str | None) -> bool:
    return isinstance(target, str) and (target.startswith("keel://originals/") or
                                        target.startswith("keel://knowledge/ko_"))


def version_key(version: dict | None) -> str:
    if not version:
        return "-"
    return version.get("object_revision") or version.get("revision") or "-"


class Indexes:
    def __init__(self):
        self.reset()

    def reset(self):
        self.count = 0
        self.last_id = None
        self.audit_count = 0
        self.audit_last = None
        # acceptance index: canonical ref -> {"current": entry, "versions": {key: entry}, "history": [ev ids]}
        self.acceptance: dict[str, dict] = {}
        self.entries: dict[str, dict] = {}          # disposition event id -> entry
        self.event_meta: dict[str, dict] = {}       # disposition event id -> facts needed by reversal
        self.proposals: dict[str, dict] = {}
        self.authority: dict[str, dict] = {}
        self.first_delegation_time: str | None = None
        self.fire: dict[str, dict] = {}
        self.fire_duplicates: list[str] = []
        self.automated_dispositions: dict[str, str | None] = {}   # disposition event id -> fire key
        self.fallback: dict[str, dict] = {}
        self.fallback_keys: set[str] = set()
        self.overrides: set[str] = set()
        self.alerts: set[str] = set()
        self.reversals: list[str] = []
        self.received: dict[str, str] = {}
        self.disclosure: dict[str, dict] = {}
        # Effect-budget window (§7.7, F3): accepted fires of the trailing hour only, sorted by time, with
        # per-record and per-agent counters; pruned from the front, so a budget check never visits the history.
        self.window: list[tuple[float, int, str | None, str | None]] = []
        self.window_seq = 0
        self.window_records: dict[str, int] = {}
        self.window_agents: dict[str, int] = {}
        # Pre-Phase A human rejections without a content digest, backfilled from stored proposal bodies (C-D3).
        self.legacy_rejections: list[tuple[str, str]] = []
        self.dirty: set[str] = set(FILE_OF.values())

    # ------------------------------------------------------------------ build
    def refresh(self, store) -> bool:
        if store.events.verify_authenticated() or store.audit.verify_authenticated():
            raise KeelError(503, "keel_blocked", "ledger_integrity_failed")
        changed = False
        recs = store.events._verified_records
        if self.count > len(recs) or (self.count and recs[self.count - 1].get("event_id") != self.last_id):
            self.reset()
        if self.count < len(recs):
            for ev in recs[self.count:]:
                self._apply(ev)
            self.count = len(recs)
            self.last_id = recs[-1].get("event_id")
            changed = True
        if self.legacy_rejections:
            self._backfill_rejections(store)
        audit = store.audit._verified_records
        if self.audit_count > len(audit) or (self.audit_count and
                                             audit[self.audit_count - 1].get("audit_id") != self.audit_last):
            self.disclosure = {}
            self.audit_count = 0
            self.dirty.add(FILE_OF["disclosure"])
        if self.audit_count < len(audit):
            for rec in audit[self.audit_count:]:
                if rec.get("record_type") == "context_receipt":
                    self._disclose(rec)
                    self.dirty.add(FILE_OF["disclosure"])
            self.audit_count = len(audit)
            self.audit_last = audit[-1].get("audit_id")
            changed = True
        return changed

    def _disclose(self, rec: dict) -> None:
        for r in rec.get("returned", []):
            key = f"{r.get('ref')}@{r.get('object_revision') or r.get('sha256')}"
            d = self.disclosure.setdefault(key, {"count": 0, "receipts": [], "recipients": []})
            d["count"] += 1
            d["receipts"] = (d["receipts"] + [rec["audit_id"]])[-DISCLOSURE_KEEP:]
            if rec.get("recipient") and rec["recipient"] not in d["recipients"]:
                d["recipients"].append(rec["recipient"])

    def _backfill_rejections(self, store) -> None:
        """C-D3 (design §10.4, RA §4.5): a human `item_rejected` written before Phase A carries no
        `content_sha256`. Its rejected bytes are still the stored proposal body, which proposals never rewrite
        (closing and reversal change only frontmatter), so the override key is derived from it here. Entries whose
        proposal file is not in the trusted head yet stay pending and are retried on the next refresh."""
        from .util import sha256_hex
        files = store.snapshot()
        pending = []
        for proposal_ref, eid in self.legacy_rejections:
            data = files.get(f"proposals/{proposal_ref.rsplit('/', 1)[-1]}.md")
            end = data.find(b"\n---\n", 4) if data is not None and data.startswith(b"---\n") else -1
            if end < 0:
                pending.append((proposal_ref, eid))
                continue
            self.overrides.add(f"content:{sha256_hex(data[end + 5:])}")
            self.dirty.add(FILE_OF["overrides"])
        self.legacy_rejections = pending

    def _window_add(self, epoch: float | None, record_ref: str | None, agent: str | None) -> None:
        if epoch is None:
            return
        self.window_seq += 1
        bisect.insort(self.window, (epoch, self.window_seq, record_ref, agent))
        self.window_records[record_ref] = self.window_records.get(record_ref, 0) + 1
        self.window_agents[agent] = self.window_agents.get(agent, 0) + 1

    def effect_counts(self, record_ref: str, agent: str, now: datetime | None = None) -> tuple[int, int]:
        """Accepted fires in the trailing hour for a record and an agent: O(expired entries), never O(history)."""
        cutoff = ((now or datetime.now(timezone.utc)) - timedelta(seconds=EFFECT_WINDOW_SECONDS)).timestamp()
        drop = 0
        while drop < len(self.window) and self.window[drop][0] < cutoff:
            _, _, r, a = self.window[drop]
            self.window_records[r] -= 1
            self.window_agents[a] -= 1
            if not self.window_records[r]:
                del self.window_records[r]
            if not self.window_agents[a]:
                del self.window_agents[a]
            drop += 1
        if drop:
            del self.window[:drop]
        return self.window_records.get(record_ref, 0), self.window_agents.get(agent, 0)

    def _apply(self, ev: dict) -> None:
        et = ev.get("event_type")
        eid = ev.get("event_id")
        if et == "item_received" and ev.get("target_ref"):
            self.received.setdefault(ev["target_ref"], eid)
        if et in OUTCOME_OF:
            self._disposition(ev)
            self.dirty.update((FILE_OF["acceptance"], FILE_OF["proposals"], FILE_OF["overrides"]))
        elif et == "state_reverted":
            self._reverted(ev)
            self.dirty.update((FILE_OF["acceptance"], FILE_OF["overrides"]))
        elif et in ("delegation_created", "delegation_confirmed", "delegation_renewed",
                    "delegation_state_changed", "delegation_ended"):
            self._lifecycle(ev)
            self.dirty.add(FILE_OF["authority"])
        elif et == "delegation_applied" and ev.get("fire_key"):     # scoped projections omit the key
            key = ev.get("fire_key")
            if key in self.fire:
                self.fire_duplicates.append(key)
            self.fire[key] = {"disposition_event_id": ev.get("disposition_event_id"), "outcome": ev.get("outcome"),
                              "record_ref": ev.get("record_ref"), "agent": ev.get("agent"),
                              "canonical_ref": ev.get("canonical_ref"), "time": ev.get("recorded_time"),
                              "event_id": eid}
            if ev.get("outcome") == "accepted":
                epoch = _epoch(ev.get("recorded_time"))
                # Replay/rebuild: fires already outside the budget window never enter it, so the first budget
                # check after a restart visits none of them (scale follow-up to F3).
                if epoch is not None and epoch >= datetime.now(timezone.utc).timestamp() - EFFECT_WINDOW_SECONDS:
                    self._window_add(epoch, ev.get("record_ref"), ev.get("agent"))
            self.dirty.add(FILE_OF["fire"])
        elif et == "delegation_fallback":
            self.dirty.add(FILE_OF["fallback"])
            if ev.get("dedup_key"):
                self.fallback_keys.add(ev["dedup_key"])
            self.fallback[f"{ev.get('canonical_ref')}|{version_key(ev.get('version'))}"] = {
                "outcome": "fallback", "reason": ev.get("reason"), "delegation": ev.get("delegation_ref"),
                "event_id": eid}
        elif et == "automation_burst_detected" and ev.get("dedup_key"):
            self.alerts.add(ev["dedup_key"])

    def _disposition(self, ev: dict) -> None:
        status = OUTCOME_OF[ev["event_type"]]
        actors = ev.get("actors") or [{}]
        human = actors[0].get("principal_type") == "human"
        if ev.get("proposal_ref"):
            self.proposals[ev["proposal_ref"]] = {"status": status, "event_id": ev["event_id"],
                                                  "decider": principal_object(actors[0]), "human": human}
        if ev.get("automation"):
            self.automated_dispositions[ev["event_id"]] = ev["automation"].get("fire_key")
        if human and status == "rejected":
            sha = ev.get("content_sha256") or (ev.get("target_revision")
                                                if str(ev.get("target_ref", "")).startswith("keel://originals/")
                                                else None)
            if sha:
                self.overrides.add(f"content:{sha}")
            elif ev.get("proposal_ref") and str(ev.get("target_ref", "")).startswith("keel://knowledge/ko_"):
                # legacy knowledge rejection: the rejected bytes are the proposal body (C-D3)
                self.legacy_rejections.append((ev["proposal_ref"], ev["event_id"]))
        target = ev.get("target_ref")
        if not is_canonical(target):
            return
        acc = ev.get("acceptance")
        if acc is None:   # legacy, pre-Phase A event: a human decision
            acc = {"status": status, "route": "human" if human else "unknown", "event_id": ev["event_id"],
                   "version": {"revision": ev.get("target_revision"), "object_revision": None},
                   "accepted_by": principal_object(actors[0]), "accepted_via": None, "submitted_by": None,
                   "self_accepted": False, "review_relation": "human_review", "second_review": "n/a",
                   "history": []}
        slot = self.acceptance.setdefault(target, {"current": None, "versions": {}, "history": []})
        key = version_key(acc.get("version"))
        prev = slot["versions"].get(key) or (slot["current"] if target.startswith("keel://originals/") else None)
        if status == "accepted":
            trust = {"origin": "internal" if acc.get("route") == "human" else "external_untrusted",
                     "basis_event_id": ev["event_id"] if acc.get("route") == "human" else None,
                     "version": acc.get("version")}
        else:   # rejection and deferral never promote trust (§8.2)
            trust = copy.deepcopy(prev["trust"]) if prev else {"origin": "external_untrusted",
                                                                "basis_event_id": None,
                                                                "version": acc.get("version")}
        entry = {"acceptance": acc, "reversal": None, "trust": trust}
        slot["versions"][key] = entry
        slot["current"] = entry
        slot["history"].append(ev["event_id"])
        self.entries[ev["event_id"]] = entry
        self.event_meta[ev["event_id"]] = {
            "commit": ev.get("commit"), "target_ref": target, "proposal_ref": ev.get("proposal_ref"),
            "collection": ev.get("collection"), "sensitivity": ev.get("sensitivity"),
            "kind": ev.get("disposition_kind"), "content_sha256": ev.get("content_sha256"),
            "route": acc.get("route"), "status": status, "version": acc.get("version"),
            "delegation_ref": (ev.get("automation") or {}).get("record_ref"),
            "generation": (ev.get("automation") or {}).get("generation")}

    def _reverted(self, ev: dict) -> None:
        target = ev.get("target_ref") or (ev.get("target_object_ids") or [None])[0]
        self.reversals.append(ev["event_id"])
        for k in ev.get("override_keys", []):
            self.overrides.add(k)
        if not is_canonical(target):
            return
        slot = self.acceptance.setdefault(target, {"current": None, "versions": {}, "history": []})
        restored = ev.get("restored") or {}
        removed = ev.get("removed") or {}
        block = {"event_id": ev["event_id"], "by": (ev.get("actors") or [{}])[0].get("actor_id"),
                 "outcome": ev.get("outcome") or restored.get("status"), "removed_event_id": removed.get("event_id")}
        if restored.get("acceptance_event_id"):
            base = self.entries.get(restored["acceptance_event_id"])
            entry = {"acceptance": copy.deepcopy(base["acceptance"]) if base else None, "reversal": block,
                     "trust": copy.deepcopy(base["trust"]) if base else {"origin": "external_untrusted",
                                                                          "basis_event_id": None,
                                                                          "version": restored.get("version")}}
            slot["versions"][version_key(restored.get("version"))] = entry
        else:
            key = version_key(removed.get("version"))
            current = slot["versions"].get(key) or slot["current"] or {"acceptance": None, "trust": None}
            entry = dict(current, reversal=block)
            slot["versions"][key] = entry
        slot["current"] = entry
        slot["history"].append(ev["event_id"])

    def _lifecycle(self, ev: dict) -> None:
        did = ev.get("delegation_id")
        if not did:
            return
        a = self.authority.setdefault(did, {"confirmations": [], "lifecycle": []})
        if ev["event_type"] in ("delegation_created", "delegation_confirmed", "delegation_renewed"):
            a["confirmations"].append({"type": ev["event_type"], "actor_id": ev.get("actor_id"),
                                       "record_sha256": ev.get("record_sha256"), "generation": ev.get("generation"),
                                       "event_id": ev["event_id"], "at": ev.get("recorded_time"),
                                       "independent_of_delegate": ev.get("independent_of_delegate")})
        if ev["event_type"] == "delegation_created" and self.first_delegation_time is None:
            self.first_delegation_time = ev.get("recorded_time")
        a["lifecycle"].append({"type": ev["event_type"], "event_id": ev["event_id"], "state": ev.get("state"),
                               "at": ev.get("recorded_time"), "reason": ev.get("state_reason")})

    # ------------------------------------------------------------------ queries
    def current_entry(self, canonical: str, version: dict | None = None) -> dict | None:
        slot = self.acceptance.get(canonical)
        if not slot:
            return None
        if version is None:
            return slot["current"]
        for key in (version.get("object_revision"), version.get("revision")):
            if key and key in slot["versions"]:
                return slot["versions"][key]
        return None

    def history(self, canonical: str) -> list[str]:
        return list((self.acceptance.get(canonical) or {}).get("history", []))

    def status_of_originals(self) -> dict[str, str]:
        out = {}
        for ref, slot in self.acceptance.items():
            if ref.startswith("keel://originals/") and slot["current"] and slot["current"]["acceptance"]:
                out[ref] = slot["current"]["acceptance"]["status"]
        return out

    # ------------------------------------------------------------------ persistence
    def dirty_files(self) -> dict[str, bytes]:
        """Only the index files whose records changed since the last write (F3); clears the dirty set."""
        names, self.dirty = self.dirty, set()
        if not names:
            return {}
        return self._serialize(names)

    def files(self) -> dict[str, bytes]:
        return self._serialize(set(FILE_OF.values()))

    def _serialize(self, names: set[str]) -> dict[str, bytes]:
        out = {}
        if FILE_OF["acceptance"] in names:
            out[FILE_OF["acceptance"]] = canonical_json(
                {r: {"current": s["current"], "versions": s["versions"], "history": s["history"]}
                 for r, s in sorted(self.acceptance.items())})
        simple = {FILE_OF["proposals"]: lambda: self.proposals, FILE_OF["authority"]: lambda: self.authority,
                  FILE_OF["fire"]: lambda: {"fires": self.fire, "duplicates": self.fire_duplicates},
                  FILE_OF["fallback"]: lambda: self.fallback, FILE_OF["overrides"]: lambda: sorted(self.overrides),
                  FILE_OF["disclosure"]: lambda: self.disclosure}
        for name, value in simple.items():
            if name in names:
                out[name] = canonical_json(value())
        return {n: out[n] for n in INDEX_FILES if n in out}

    def snapshot(self) -> dict:
        """Comparable view for the replay test (§13)."""
        return {name: json.loads(data) for name, data in self.files().items()} | {
            "alerts": sorted(self.alerts), "fallback_keys": sorted(k for k in self.fallback_keys if k)}
