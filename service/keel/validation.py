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


def validate_request(body, endpoint=None):
    if not isinstance(body, dict):
        raise KeelError(400, "invalid_request", "object_required")
    from pydantic import ValidationError
    try:
        schema = REQUEST_SCHEMAS.get(endpoint, RequestInput)
        if endpoint and endpoint.startswith("PUT /v1/knowledge/"):
            schema = RevisionRequest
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
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict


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


class ProposeRequest(RequestInput):
    target_ref: str | None = None
    decision: dict[str, Any] | None = None


class AcceptRequest(RequestInput):
    target_ref: str
    target_revision: str
    outcome: Literal['accepted', 'rejected', 'deferred', 'conflicted']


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
