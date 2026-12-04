# SPDX-License-Identifier: Apache-2.0
"""HTTP adapter for the Keel service contract v1-draft (RA §5). Thin: all logic lives in service.py."""
from __future__ import annotations

from typing import Any

from fastapi import Body, Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import exports, intake
from .config import Settings
from .service import Principal, Service
from .util import KeelError, canonical_json, new_id

_HTTP_CODES = {400: "invalid_request", 401: "unauthenticated", 403: "forbidden", 404: "not_found", 405: "invalid_request",
               409: "conflict", 413: "too_large", 422: "refused_by_policy", 429: "rate_limited", 503: "unavailable"}


def create_app(settings: Settings | None = None) -> FastAPI:
    service = Service(settings or Settings.from_env())
    app = FastAPI(title="Keel contract service", version="0.1.0", docs_url=None, redoc_url=None)
    app.state.service = service

    def envelope(status: int, error: str, reason: str, rid: str, **extra) -> JSONResponse:
        # Never echo request content (RA §5.7): only codes, the request id and refs the caller already holds.
        return JSONResponse({"error": error, "reason_code": reason, "request_id": rid, **extra}, status_code=status)

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        rid = new_id("rq")
        request.state.rid = rid
        length = request.headers.get("content-length")
        if length:
            try:
                declared = int(length)
                if declared < 0:
                    raise ValueError()
            except ValueError:
                return envelope(400, "invalid_request", "malformed_content_length", rid)
            if declared > service.settings.max_body_bytes:
                return envelope(413, "too_large", "request_body_too_large", rid)
        chunks, total = [], 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > service.settings.max_body_bytes:
                return envelope(413, "too_large", "request_body_too_large", rid)
            chunks.append(chunk)
        request._body = b"".join(chunks)
        response = await call_next(request)
        response.headers["X-Request-Id"] = rid
        return response

    @app.exception_handler(KeelError)
    async def keel_error(request: Request, exc: KeelError):
        extra = {k: v for k, v in exc.extra.items() if not k.startswith("_")}
        return envelope(exc.status, exc.error, exc.reason_code, request.state.rid, **extra)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return envelope(400, "invalid_request", "malformed_request", request.state.rid)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        return envelope(exc.status_code, _HTTP_CODES.get(exc.status_code, "error"), "http_error", request.state.rid)

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):
        return envelope(500, "internal_error", "internal_error", request.state.rid)

    def principal(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        token = authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else None
        return service.authenticate(token, request.state.rid, request.client.host if request.client else "unknown")

    def write(request: Request, p: Principal, endpoint: str, key: str | None, body: Any, fn, redact=None) -> dict:
        return service.idempotent(p, endpoint, key, canonical_json(body) if body is not None else b"", fn, redact)

    # ---------------------------------------------------------------- discovery, identity, status
    @app.get("/.well-known/keel")
    def well_known():
        return service.well_known()

    @app.get("/v1/whoami")
    def whoami(p: Principal = Depends(principal)):
        return service.whoami(p)

    @app.get("/v1/status")
    def status(p: Principal = Depends(principal)):
        return service.status(p)

    # ---------------------------------------------------------------- items
    @app.post("/v1/ingest")
    def ingest(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
               idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/ingest", idempotency_key, body,
                     lambda: service.ingest(p, body, rid, idempotency_key))

    @app.post("/v1/retrieve")
    def retrieve(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal)):
        return service.retrieve(p, body, request.state.rid)

    @app.get("/v1/items")
    def list_items(request: Request, p: Principal = Depends(principal), collection: str | None = None,
                   status: str | None = None, cursor: str | None = None, limit: int = Query(100, ge=1, le=1000),
                   include_rejected: bool = False):
        return service.list_items(p, request.state.rid, collection, status, cursor, limit, include_rejected)

    @app.get("/v1/items/{item_ref:path}")
    def get_item(request: Request, item_ref: str, p: Principal = Depends(principal)):
        if item_ref.startswith("keel:/") and not item_ref.startswith("keel://"):
            item_ref = "keel://" + item_ref[len("keel:/"):]  # some clients collapse the double slash
        return service.get_item(p, item_ref, request.state.rid)

    # ---------------------------------------------------------------- knowledge and proposals
    @app.post("/v1/knowledge")
    def knowledge_create(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
                         idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/knowledge", idempotency_key, body,
                     lambda: service.knowledge_create(p, body, rid, idempotency_key))

    @app.put("/v1/knowledge/{ko_id}")
    def knowledge_update(request: Request, ko_id: str, body: dict[str, Any] = Body(...),
                         p: Principal = Depends(principal), idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, f"PUT /v1/knowledge/{ko_id}", idempotency_key, body,
                     lambda: service.knowledge_update(p, ko_id, body, rid, idempotency_key))

    @app.post("/v1/propose")
    def propose(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
                idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/propose", idempotency_key, body,
                     lambda: service.propose(p, body, rid, idempotency_key))

    @app.get("/v1/proposals")
    def proposals(request: Request, p: Principal = Depends(principal), state: str | None = None):
        return service.list_proposals(p, request.state.rid, state)

    @app.post("/v1/accept")
    def accept(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
               idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/accept", idempotency_key, body,
                     lambda: service.accept(p, body, rid, idempotency_key))

    # ---------------------------------------------------------------- events and governance
    @app.post("/v1/events")
    def events(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
               idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/events", idempotency_key, body,
                     lambda: service.record_event(p, body, rid, idempotency_key))

    @app.post("/v1/grants")
    def grant_issue(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
                    idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/grants", idempotency_key, body,
                     lambda: service.grant_issue(p, body, rid, idempotency_key))

    @app.delete("/v1/grants/{grant_id}")
    def grant_revoke(request: Request, grant_id: str, p: Principal = Depends(principal),
                     idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, f"DELETE /v1/grants/{grant_id}", idempotency_key, None,
                     lambda: service.grant_revoke(p, grant_id, rid, idempotency_key))

    @app.post("/v1/credentials")
    def credential_issue(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
                         idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid

        def redact(resp: dict) -> dict:  # the token is shown once and never stored in the idempotency index
            return dict(resp, credential=dict(resp["credential"], token=None, token_shown_once=True))

        return write(request, p, "POST /v1/credentials", idempotency_key, body,
                     lambda: service.credential_issue(p, body, rid, idempotency_key), redact)

    @app.post("/v1/enrollments")
    def enrollment_start(request: Request, p: Principal = Depends(principal),
                         idempotency_key: str | None = Header(default=None)):
        return write(request, p, "POST /v1/enrollments", idempotency_key, {},
                     lambda: service.enrollment_start(p, request.state.rid),
                     lambda r: dict(r, enrollment_code=None))

    @app.post("/v1/enrollments/{eid}/approve")
    def enrollment_approve(eid: str, request: Request, p: Principal = Depends(principal),
                           idempotency_key: str | None = Header(default=None)):
        return write(request, p, f"POST /v1/enrollments/{eid}/approve", idempotency_key, {},
                     lambda: service.enrollment_approve(p, eid, request.state.rid))

    @app.post("/v1/enrollments/{eid}/redeem")
    def enrollment_redeem(eid: str, request: Request, body: dict[str, Any] = Body(...)):
        # Strict, separate source/code budgets for this unauthenticated path.
        service.limit_enrollment_attempts(request.client.host if request.client else "unknown", body.get("enrollment_code"))
        return service.enrollment_redeem(eid, body.get("enrollment_code"), body.get("subject"), request.state.rid)

    @app.delete("/v1/credentials/{credential_id}")
    def credential_revoke(request: Request, credential_id: str, p: Principal = Depends(principal),
                          idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, f"DELETE /v1/credentials/{credential_id}", idempotency_key, None,
                     lambda: service.credential_revoke(p, credential_id, rid, idempotency_key))

    # ---------------------------------------------------------------- Phase A: scoped delegations (design §6, §10, §11)
    @app.post("/v1/delegations/preview")
    def delegation_preview(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal)):
        return service.delegation_preview(p, body, request.state.rid)       # read-only; no Idempotency-Key

    @app.post("/v1/delegations")
    def delegation_create(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
                          idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/delegations", idempotency_key, body,
                     lambda: service.delegation_create(p, body, rid, idempotency_key))

    @app.get("/v1/delegations")
    def delegation_list(request: Request, p: Principal = Depends(principal)):
        return service.delegation_list(p, request.state.rid)

    @app.get("/v1/delegations/{did}")
    def delegation_get(request: Request, did: str, p: Principal = Depends(principal)):
        return service.delegation_get(p, did, request.state.rid)

    @app.post("/v1/delegations/{did}/confirm")
    def delegation_confirm(request: Request, did: str, body: dict[str, Any] = Body(...),
                           p: Principal = Depends(principal), idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, f"POST /v1/delegations/{did}/confirm", idempotency_key, body,
                     lambda: service.delegation_confirm(p, did, body, rid, idempotency_key))

    @app.post("/v1/delegations/{did}/renew/preview")
    def delegation_renew_preview(request: Request, did: str, body: dict[str, Any] = Body(...),
                                 p: Principal = Depends(principal)):
        return service.delegation_renew_preview(p, did, body, request.state.rid)

    @app.post("/v1/delegations/{did}/renew")
    def delegation_renew(request: Request, did: str, body: dict[str, Any] = Body(...),
                         p: Principal = Depends(principal), idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, f"POST /v1/delegations/{did}/renew", idempotency_key, body,
                     lambda: service.delegation_renew(p, did, body, rid, idempotency_key))

    @app.delete("/v1/delegations/{did}")
    def delegation_end(request: Request, did: str, p: Principal = Depends(principal),
                       idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, f"DELETE /v1/delegations/{did}", idempotency_key, None,
                     lambda: service.delegation_end(p, did, rid, idempotency_key))

    @app.post("/v1/reversals")
    def reversal(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
                 idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/reversals", idempotency_key, body,
                     lambda: service.reversal(p, body, rid, idempotency_key))

    @app.get("/v1/automation/feed")
    def automation_feed(request: Request, p: Principal = Depends(principal), after: str | None = None,
                        limit: int = Query(100, ge=1, le=1000)):
        from .automation import automation_feed as feed
        return feed(service, p, after, limit, request.state.rid)

    @app.get("/v1/automation/summaries/{day}")
    def automation_summary(request: Request, day: str, p: Principal = Depends(principal)):
        from .automation import automation_summary as summary
        return summary(service, p, day, request.state.rid)

    @app.post("/v1/exports")
    def export(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
               idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid
        return write(request, p, "POST /v1/exports", idempotency_key, body,
                     lambda: exports.export(service, p, body, rid, idempotency_key))

    @app.post("/v1/intake-packages")
    def intake_packages(request: Request, body: dict[str, Any] = Body(...), p: Principal = Depends(principal),
                        idempotency_key: str | None = Header(default=None)):
        rid = request.state.rid

        def run():
            rec = intake.import_package(service, p, body, rid, idempotency_key)
            from .checks import check_grounding

            rec["grounding_check"] = {"passed": check_grounding(service)["passed"]}  # after every intake (RA §6)
            return rec

        return write(request, p, "POST /v1/intake-packages", idempotency_key, body, run)

    # Publish the enforced nested request schema while preserving exact caller bytes for receipts.
    from fastapi.openapi.utils import get_openapi
    from .validation import RequestInput, PackageManifest, PackageDocuments, REQUEST_SCHEMAS
    def typed_openapi():
        if app.openapi_schema is None:
            schema = get_openapi(title=app.title, version=app.version, routes=app.routes)
            components = schema.setdefault("components", {}).setdefault("schemas", {})
            request_schema = RequestInput.model_json_schema(ref_template="#/components/schemas/{model}")
            components.update(request_schema.pop("$defs", {}))
            components["RequestInput"] = request_schema
            for model in REQUEST_SCHEMAS.values():
                model_schema = model.model_json_schema(ref_template="#/components/schemas/{model}")
                components.update(model_schema.pop("$defs", {}))
                components[model.__name__] = model_schema
            components["PackageManifest"] = PackageManifest.model_json_schema()
            components["PackageDocuments"] = PackageDocuments.model_json_schema()
            for path, methods in schema["paths"].items():
                for method, operation in methods.items():
                    if "requestBody" in operation and not path.endswith("/redeem"):
                        from .validation import DELEGATION_SCHEMAS, delegation_endpoint
                        named = delegation_endpoint(method.upper() + " " + path)
                        model = DELEGATION_SCHEMAS[named] if named else \
                            REQUEST_SCHEMAS.get(method.upper() + " " + path, RequestInput)
                        components.setdefault(model.__name__, model.model_json_schema(
                            ref_template="#/components/schemas/{model}"))
                        operation["requestBody"]["content"]["application/json"]["schema"] = {"$ref": "#/components/schemas/" + model.__name__}
            app.openapi_schema = schema
        return app.openapi_schema
    app.openapi = typed_openapi
    return app
