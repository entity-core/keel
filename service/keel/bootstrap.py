# SPDX-License-Identifier: Apache-2.0
"""`keel admin bootstrap`: record the founding decision as the first commit and events (RA §4.3)."""
from __future__ import annotations

import yaml

from .model import DECISION_RIGHT_KINDS, GRANT_OPERATIONS, SystemModel
from .service import scan_for_secrets, API_VERSIONS, EXPORT_FORMAT_VERSION, KEEL_VERSION, Service
from .util import safe_yaml, to_utc, KeelError, new_id, ref, sha256_hex, utc_now


def _dump(value) -> bytes:
    return yaml.safe_dump(value, sort_keys=False, allow_unicode=True).encode()


def validate(fd: dict) -> None:
    def fail(msg: str):
        raise KeelError(400, "invalid_founding_decision", msg)

    actors = {a["id"]: a for a in fd.get("actors", [])}
    gov = fd.get("governance_layer") or []
    if not gov:
        fail("governance_layer is required")
    for a in gov + [fd.get("operational_owner")]:
        if actors.get(a, {}).get("principal_type") != "human":
            fail(f"{a} must be a human actor")
    approved = set(fd.get("founding_decision", {}).get("approved_by", []))
    if approved != set(gov):
        fail("the founding decision must be approved by the whole governance layer (spec §23.5)")
    roles = {r["id"] for r in fd.get("roles", [])}
    for a in actors.values():
        if a.get("principal_type") != "human":
            fail(f"actor {a['id']}: agents are declared under `agents`, actors are humans")
        if set(a.get("roles", [])) - roles:
            fail(f"actor {a['id']} has an unknown role")
    for r in fd.get("decision_rights", []):
        if r.get("kind") not in DECISION_RIGHT_KINDS:
            fail(f"decision right {r.get('id')}: unknown kind")
    classes = {d["id"] for d in fd.get("classification", {}).get("data_classes", [])}
    levels = fd.get("classification", {}).get("sensitivity_levels", [])
    for c in fd.get("collections", []):
        if c.get("data_class") not in classes:
            fail(f"collection {c['id']}: unknown data class")
    agents = {a["id"]: a for a in fd.get("agents", [])}
    for a in agents.values():
        if a.get("owner") not in actors:
            fail(f"agent {a['id']}: owner must be a human actor")
    for g in fd.get("grants", []):
        if g.get("actor") not in actors and g.get("actor") not in agents:
            fail(f"grant for unknown actor {g.get('actor')}")
        if g.get("granted_by") not in gov:
            fail("founding grants are issued by a governance member")
        if set(g.get("data_classes", [])) - classes or set(g.get("operations", [])) - GRANT_OPERATIONS:
            fail(f"grant for {g['actor']}: unknown data class or operation")
        if g.get("max_sensitivity", "internal") not in levels:
            fail(f"grant for {g['actor']}: unknown sensitivity")


def render_founding_markdown(fd: dict, source: bytes) -> bytes:
    meta = fd.get("founding_decision", {})
    lines = [
        "# Founding decision", "",
        f"Decided at: {meta.get('decided_at', 'unspecified')}  ",
        f"Approved by (governance layer): {', '.join(meta.get('approved_by', []))}  ",
        f"Operational owner: {fd.get('operational_owner')}  ",
        f"Source SHA-256: {sha256_hex(source)}", "",
        "The first roles, decision rights, agent definitions and grants below were approved by the governance "
        "layer and recorded by `keel admin bootstrap` (spec §23.5, RA §4.3).", "",
        "```yaml", source.decode().rstrip(), "```", "",
    ]
    return "\n".join(lines).encode()


def bootstrap(service: Service, source: bytes) -> dict:
    store = service.store
    if service.bootstrapped() or store.repo_exists():
        raise KeelError(409, "already_bootstrapped", "bootstrap_is_disabled")
    fd = safe_yaml(source)
    if scan_for_secrets(source):
        raise KeelError(422, "refused_by_policy", "credential_material")
    validate(fd)
    with store.write_lock():
        if service.bootstrapped() or store.repo_exists() or (store.secrets / "bootstrap.started.json").exists():
            raise KeelError(409, "already_bootstrapped", "bootstrap_is_disabled")
        timestamp = fd["founding_decision"].get("decided_at")
        if timestamp:
            to_utc(str(timestamp))
        store.secret_save("bootstrap.started.json", {"time": utc_now(), "source_sha256": sha256_hex(source)})
        entity_id = new_id("ent")
        files: dict[str, bytes] = {
            "system/keel.yaml": _dump({"keel": {
                "entity_id": entity_id, "name": fd.get("entity", {}).get("name"),
                "operational_owner": fd["operational_owner"], "keel_version": KEEL_VERSION,
                "api_versions": API_VERSIONS, "export_format_version": EXPORT_FORMAT_VERSION,
                "profile": fd.get("entity", {}).get("profile", "self_hosted"), "spec_version": "eios-1.4"}}),
            "system/founding-decision.md": render_founding_markdown(fd, source),
            "system/roles.yaml": _dump({"roles": fd.get("roles", [])}),
            "system/decision-rights.yaml": _dump({"governance_layer": fd["governance_layer"],
                                                  "decision_rights": fd.get("decision_rights", [])}),
            "system/circles.yaml": _dump({"circles": fd.get("circles", [])}),
            "system/terms.md": (fd.get("terms") or "# Data-use terms\n\nNot yet written.\n").encode(),
            "system/classification.yaml": _dump(fd.get("classification", {})),
            "system/boundaries.yaml": _dump(fd.get("boundaries", {"hard": [], "soft": []})),
            "system/guarded-actions.yaml": _dump({"guarded_actions": fd.get("guarded_actions", [])}),
            "system/retention.yaml": _dump(fd.get("retention", {"audit_stream": {"retain_days": 2555}})),
            "system/collections.yaml": _dump({"collections": fd.get("collections", [])}),
            "system/processors.yaml": _dump({"processors": fd.get("processors", [])}),
            "system/deployment.yaml": _dump(fd.get("deployment", {"components": [
                {"id": "contract_service", "placement": "keel_host", "authority": "entity_keel"}]})),
            "system/audit-settings.yaml": _dump(fd.get("audit_settings", {
                "incident_record_types": ["incident_candidate"]})),
            "system/checks/grounding.yaml": _dump({"questions": fd.get("grounding", {}).get("questions", [])}),
            "system/provisioning-manifest.yaml": _dump({"provisioned_at": utc_now(), "keel_version": KEEL_VERSION,
                                                        "signing": store.signer.enabled,
                                                        "founding_decision_sha256": sha256_hex(source)}),
        }
        for a in fd.get("actors", []):
            files[f"system/actors/{a['id']}.yaml"] = _dump(a)
        for a in fd.get("agents", []):
            files[f"system/agents/{a['id']}.yaml"] = _dump(dict({"state": "active"}, **a))
        grants = []
        for g in fd.get("grants", []):
            rec = dict(g, id=g.get("id") or new_id("gr"), state="active", issued_at=utc_now())
            rec["expires_at"] = str(rec["expires_at"]) if rec.get("expires_at") else None
            grants.append(rec)
            files[f"system/grants/{rec['id']}.yaml"] = _dump(rec)
        files["knowledge/.keep"] = b""
        files["proposals/.keep"] = b""
        SystemModel(files)  # must load
        store.init_repo()
        head = store.commit(files, "Founding decision (bootstrap)")
        fd_ref = ref("system", "founding-decision")
        approvers = [{"actor_id": a, "principal_type": "human", "role": "approver"}
                     for a in fd["founding_decision"]["approved_by"]]
        ev, _ = service.emit("decision_approved", None, None, related=[fd_ref], target_ref=fd_ref, commit=head,
                             decision={"decision_type": "founding_decision"}, approvers=approvers,
                             approval={"approval_required": True, "approval_status": "approved"},
                             event_time=fd["founding_decision"].get("decided_at") and str(
                                 fd["founding_decision"]["decided_at"]))
        for a in fd.get("agents", []):
            service.emit("agent_definition_updated", None, None, target_ref=ref("system", f"agent/{a['id']}"),
                         cause_event_id=ev["event_id"], commit=head)
        for g in grants:
            gref = ref("system", f"grant/{g['id']}")
            service.emit("grant_issued", None, None, target_ref=gref, cause_event_id=ev["event_id"], commit=head)
            service.emit("access_changed", None, None, target_ref=gref, change="grant_issued", commit=head)
        m = service.model()
        tokens = {}
        for a in fd.get("actors", []):
            rec, token = service.issue_credential(a["id"], m, label="bootstrap")
            service.emit("access_changed", None, None, target_ref=ref("system", f"credential/{rec['id']}"),
                         change="credential_issued", principal=a["id"], cause_event_id=ev["event_id"])
            tokens[a["id"]] = {"credential_id": rec["id"], "token": token}
        (store.secrets / "bootstrap.done").write_text(f"{utc_now()} {head}\n")
        from .checks import check_grounding
        outcome = check_grounding(service, record=False)
        service.set_health("retrieval", outcome["passed"], outcome["failed"])
    return {"entity_id": entity_id, "commit": head, "founding_event_id": ev["event_id"], "tokens": tokens,
            "grants": [g["id"] for g in grants]}
