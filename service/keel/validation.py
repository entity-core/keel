# SPDX-License-Identifier: Apache-2.0
"""Bounded request schemas; persisted inputs are checked before mutation."""
from .util import KeelError, canonical_json, to_utc

OBJECTS = {"metadata", "source", "decision", "scope", "default", "items", "exceptions"}
LISTS = {"evidence_refs", "related_objects", "related_sources", "operations", "data_classes", "output_recipients",
         "roles", "processors", "holders", "governance_layer", "expected_refs", "connectors", "exclusions"}
STRINGS = {"collection", "sensitivity", "max_sensitivity", "title", "summary", "purpose", "runtime", "principal",
           "actor", "rationale", "target_ref", "target_revision", "base_revision", "outcome", "event_type",
           "item_encoding", "media_type", "package_base64", "question", "retention", "source_type", "source_ref"}


def validate_shape(value, depth=0):
    if depth > 24:
        raise KeelError(400, "invalid_request", "nesting_limit")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise KeelError(400, "invalid_request", "string_keys_required")
            if v is not None and depth == 0:
                if k in OBJECTS and not isinstance(v, dict) and not (k == "scope" and (v == "full" or isinstance(v, list))):
                    raise KeelError(400, "invalid_request", "object_required")
                if k in LISTS and (not isinstance(v, list) or any(not isinstance(x, str) for x in v)):
                    raise KeelError(400, "invalid_request", "string_list_required")
                if k in STRINGS and not isinstance(v, str):
                    raise KeelError(400, "invalid_request", "string_required")
                if k in ("source_original_time", "event_time"):
                    to_utc(v)
            validate_shape(v, depth + 1)
    elif isinstance(value, list):
        if len(value) > 10000:
            raise KeelError(400, "invalid_request", "list_limit")
        for v in value:
            validate_shape(v, depth + 1)
    elif value is not None and not isinstance(value, (str, int, float, bool)):
        raise KeelError(400, "invalid_request", "invalid_value")
    if depth == 0:
        canonical_json(value)


# ---------------------------------------------------------------------------- Phase A reserved keys (design §3.3)
RESERVED_LABEL_KEYS = frozenset({
    "acceptance", "accepted_via", "accepted_by", "accepted_event", "accepted_from", "self_accepted",
    "review_relation", "second_review", "confirmations", "delegated_by", "automation", "fallback", "reversal",
    "reversed_by", "object_revision", "base_object_revision", "trust", "impact", "record_sha256", "terms_sha256",
    "candidate_sha256", "expected_record_sha256", "eligible_confirmers",
    # Server-controlled keys of §3 that are also request tokens or server labels (Codex audit point 2): the
    # approval generation, the dependency digest and the body-only base marker are never client metadata.
    "generation", "dependencies_sha256", "base_binding"})
# Everything of the record format (§3.2) outside `definition`.
DELEGATION_SERVER_KEYS = frozenset({
    "id", "form", "record_version", "confidence", "match", "fallback", "server", "generation", "created_at",
    "created_by", "effective_expires_at", "expiry_capped_by", "impact", "impact_reasons", "eligible_confirmers",
    "dependencies", "dependencies_sha256", "terms_sha256", "record_sha256", "own_agent_of", "operationalizes",
    "state", "state_reason", "state_changed_at", "state_changed_by", "confirmations", "second_review",
    "pending_renewal", "lineage"}) | RESERVED_LABEL_KEYS
# Request tokens (V2): accepted only as top-level fields of their designated endpoint.
REQUEST_TOKENS = {
    "delegation_create": {"candidate_sha256"},
    "delegation_renew": {"candidate_sha256"},
    "delegation_confirm": {"expected_record_sha256", "generation"},
    "knowledge_update": {"base_object_revision"},
}


def delegation_endpoint(endpoint: str | None) -> str | None:
    import re
    if not endpoint:
        return None
    for name, pattern in (("delegation_preview", r"POST /v1/delegations/preview"),
                          ("delegation_create", r"POST /v1/delegations"),
                          ("delegation_confirm", r"POST /v1/delegations/[^/]+/confirm"),
                          ("delegation_renew_preview", r"POST /v1/delegations/[^/]+/renew/preview"),
                          ("delegation_renew", r"POST /v1/delegations/[^/]+/renew"),
                          ("reversal", r"POST /v1/reversals")):
        if re.fullmatch(pattern, endpoint):
            return name
    return None


def refuse_server_keys_any_depth(body: dict, tokens: set[str] = frozenset()) -> None:
    """Delegation endpoints: server-controlled or reserved keys are refused at any depth (B4, V2)."""
    def walk(value, top):
        if isinstance(value, dict):
            for k, v in value.items():
                if k in DELEGATION_SERVER_KEYS and not (top and k in tokens):
                    raise KeelError(422, "server_controlled_field", f"{k}_is_server_controlled")
                walk(v, False)
        elif isinstance(value, list):
            for v in value:
                walk(v, False)
    walk(body, True)


def refuse_reserved_top_level(fields: dict | None, tokens: set[str] = frozenset()) -> None:
    """Knowledge and propose: reserved label keys are refused unconditionally at the top level (B4)."""
    for k in (fields or {}):
        if k in RESERVED_LABEL_KEYS and k not in tokens:
            raise KeelError(422, "server_controlled_field", f"{k}_is_server_controlled")


def refuse_reserved_client_fields(body: dict, tokens: set[str] = frozenset()) -> None:
    """Every write that carries client metadata or content (§3.3, B4, V2): reserved keys are refused at the top
    level of the request body (except a designated request token), of JSON `metadata` and of YAML frontmatter
    inside string `content`. Unconditional: the value is never compared with the current one."""
    from .util import split_frontmatter
    refuse_reserved_top_level(body, tokens)
    meta = body.get("metadata")
    if isinstance(meta, dict):
        refuse_reserved_top_level(meta)
    content = body.get("content")
    if isinstance(content, str):
        try:
            fm, _ = split_frontmatter(content)
        except KeelError:
            return          # unparseable frontmatter is refused by the endpoint's own content rules
        if isinstance(fm, dict):
            refuse_reserved_top_level(fm)


def validate_request(body, endpoint=None):
    if not isinstance(body, dict):
        raise KeelError(400, "invalid_request", "object_required")
    from pydantic import ValidationError
    named = delegation_endpoint(endpoint)
    if named:
        refuse_server_keys_any_depth(body, REQUEST_TOKENS.get(named, set()))
    try:
        schema = REQUEST_SCHEMAS.get(endpoint, RequestInput)
        if endpoint and endpoint.startswith("PUT /v1/knowledge/"):
            schema = RevisionRequest
        if named:
            schema = DELEGATION_SCHEMAS[named]
        schema.model_validate(body)
    except ValidationError as exc:
        raise KeelError(400, "invalid_request", "malformed_request") from exc
    validate_shape(body)
    if isinstance(body.get("scope"), dict):
        cols = body["scope"].get("collections")
        if not isinstance(cols, list) or any(not isinstance(c, str) for c in cols):
            raise KeelError(400, "invalid_request", "collection_list_required")
    if "limit" in body and (type(body["limit"]) is not int or not 1 <= body["limit"] <= 100):
        raise KeelError(400, "invalid_request", "limit_out_of_range")
    if "include_audit" in body and type(body["include_audit"]) is not bool:
        raise KeelError(400, "invalid_request", "boolean_required")


# Pydantic models publish the same endpoint input shapes enforced by validate_request.
# Extra metadata is retained, but known fields never become untyped through extras.
from typing import Annotated, Any, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

Hex64 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class SourceInput(BaseModel):
    model_config = ConfigDict(extra='allow', strict=True)
    source_type: str | None = None
    source_ref: str | None = None
    trust: str | None = None


class MetadataInput(BaseModel):
    model_config = ConfigDict(extra='allow', strict=True)
    title: str | None = None
    summary: str | None = None
    sensitivity: str | None = None
    related_sources: list[str] | None = None


class RequestInput(BaseModel):
    model_config = ConfigDict(extra='allow', strict=True)
    collection: str | None = None
    sensitivity: str | None = None
    source: SourceInput | None = None
    metadata: MetadataInput | None = None
    evidence_refs: list[str] | None = None
    related_objects: list[str] | None = None
    item: Any = None
    content: str | dict[str, Any] | None = None
    source_original_time: str | None = None
    event_time: str | None = None
    operations: list[str] | None = None
    data_classes: list[str] | None = None
    output_recipients: list[str] | None = None
    expires_at: str | None = None
    purpose: str | None = None
    principal: str | None = None
    runtime: str | None = None
    retention: str | None = None
    decision: dict[str, Any] | None = None
    limit: int | None = None
    include_audit: bool | None = None


class PackageManifest(BaseModel):
    model_config = ConfigDict(extra='allow', strict=True)
    format_version: int
    package_id: str
    prepared_by: str
    connectors: list[str] = []
    exclusions: list[str] = []


class PackageDocuments(BaseModel):
    model_config = ConfigDict(extra='allow', strict=True)
    default: dict[str, Any] | None = None
    items: dict[str, dict[str, Any]] | None = None
    collections: dict[str, dict[str, Any]] | None = None
    exceptions: dict[str, dict[str, Any]] | None = None


class IngestRequest(RequestInput):
    item: Any
    collection: str


class KnowledgeRequest(RequestInput):
    content: str
    collection: str


class RevisionRequest(RequestInput):
    content: str
    base_revision: str
    base_object_revision: Hex64 | None = None


class ProposeRequest(RequestInput):
    target_ref: str | None = None
    decision: dict[str, Any] | None = None


class SensitivityChange(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, populate_by_name=True)
    from_: str = Field(alias='from')
    to: str


class AcceptRequest(RequestInput):
    target_ref: str
    target_revision: str
    outcome: Literal['accepted', 'rejected', 'deferred', 'conflicted']
    delegation_id: str | None = None
    sensitivity_change: SensitivityChange | None = None


# ---------------------------------------------------------------------------- Phase A: scoped delegations
DELEGABLE_KINDS = ("original", "knowledge_new", "knowledge_revision", "item_acceptance")   # §7.1
MAX_SCOPE_COLLECTIONS = 20
MAX_SCOPE_SUBMITTERS = 20
MAX_DEFINITION_BYTES = 8 * 1024


class DelegationScope(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    collections: list[str] = Field(min_length=1, max_length=MAX_SCOPE_COLLECTIONS)
    item_kinds: list[str] = Field(min_length=1, max_length=len(DELEGABLE_KINDS))
    max_sensitivity: str
    submitters: list[str] | None = Field(default=None, min_length=1, max_length=MAX_SCOPE_SUBMITTERS)


class DelegationDefinition(BaseModel):
    """Client fields of a delegation record (design §3.2-§3.3), a strict allowlist."""
    model_config = ConfigDict(extra='forbid', strict=True)
    purpose: str = Field(min_length=1)
    scope_ref: str | None = None
    action: Literal['accept']
    outcomes: list[str] = Field(min_length=1, max_length=2)
    delegate: str = Field(min_length=1)
    scope: DelegationScope
    expires_at: str

    @field_validator('purpose')
    @classmethod
    def _purpose(cls, v):
        if not v.strip():
            raise ValueError('purpose must be non-empty')
        return v


class DelegationDraft(DelegationDefinition):
    expires_at: str | None = None          # preview fills a missing value (§6.1)


class DelegationPreviewRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    definition: dict[str, Any]


class DelegationCreateRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    definition: dict[str, Any]
    candidate_sha256: Hex64


class DelegationConfirmRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    expected_record_sha256: Hex64
    generation: int = Field(ge=1)


class RenewPreviewRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    expires_at: str | None = None


class RenewRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    expires_at: str
    candidate_sha256: Hex64


class ReversalRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    target_ref: str
    acceptance_event_id: str
    target_object_revision: str
    outcome: Literal['rejected', 'deferred']
    reason: str = Field(min_length=1)
    sensitivity_change: SensitivityChange | None = None


DELEGATION_SCHEMAS = {
    "delegation_preview": DelegationPreviewRequest, "delegation_create": DelegationCreateRequest,
    "delegation_confirm": DelegationConfirmRequest, "delegation_renew_preview": RenewPreviewRequest,
    "delegation_renew": RenewRequest, "reversal": ReversalRequest,
}


class EventRequest(RequestInput):
    event_type: str
    collection: str


class RetrieveRequest(RequestInput):
    question: str
    purpose: str
    include_rejected: bool | None = None


class GrantRequest(RequestInput):
    actor: str
    purpose: str
    data_classes: list[str]
    operations: list[str]


class CredentialRequest(RequestInput):
    principal: str


class ExportScope(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    collections: list[str]


class ExportRequest(RequestInput):
    scope: Literal['full'] | ExportScope
    purpose: str


class IntakeRequest(RequestInput):
    package_base64: str


REQUEST_SCHEMAS = {
    'POST /v1/ingest': IngestRequest,
    'POST /v1/knowledge': KnowledgeRequest,
    'PUT /v1/knowledge/{ko_id}': RevisionRequest,
    'POST /v1/propose': ProposeRequest,
    'POST /v1/accept': AcceptRequest,
    'POST /v1/events': EventRequest,
    'POST /v1/retrieve': RetrieveRequest,
    'POST /v1/grants': GrantRequest,
    'POST /v1/credentials': CredentialRequest,
    'POST /v1/exports': ExportRequest,
    'POST /v1/intake-packages': IntakeRequest,
}
