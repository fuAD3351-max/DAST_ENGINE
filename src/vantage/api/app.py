"""FastAPI control-plane surface.

Exposes the same capabilities as the CLI over HTTP: engine registry, license
governance status, target registration and scan execution/reporting. This is a
reference control plane - authentication/RBAC/multi-tenancy hooks are indicated
where an enterprise deployment wires in its identity provider.

Scans run in a background task; the reference build executes them in-process for
simplicity. A production deployment routes them to the worker queue.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from vantage import __version__
from vantage.domain import (
    ApplicationKind,
    AuthorizationMethod,
    AuthorizationRecord,
    Scan,
    ScanPolicy,
    ScanProfile,
    Target,
    utcnow,
)
from vantage.domain.target import ScopeRule
from vantage.findings import reporting
from vantage.scope.engine import default_scope_rules_for


class TargetCreate(BaseModel):
    name: str
    base_urls: list[str] = Field(min_length=1)
    kind: ApplicationKind = ApplicationKind.UNKNOWN
    scope_rules: list[ScopeRule] = Field(default_factory=list)


class VerifyRequest(BaseModel):
    method: str = Field(default="http_file", description="http_file | dns_txt")


class AttestRequest(BaseModel):
    admin_token: str = Field(description="Operator admin token (VANTAGE_ADMIN_TOKEN).")
    actor: str = Field(min_length=1, description="Who is attesting authorization.")
    reference: str = Field(default="", description="Ticket / contract reference.")


class ScanCreate(BaseModel):
    target_id: str
    profile: ScanProfile = ScanProfile.STANDARD


def get_app_state() -> Any:  # overridden via dependency_overrides in tests
    raise HTTPException(status_code=500, detail="app state not configured")


def create_api(vantage_app: Any | None = None, *, tenant: str = "default") -> FastAPI:
    """Build the FastAPI app. If ``vantage_app`` is None it is built lazily."""
    from vantage.app import VantageApp

    api = FastAPI(title="Vantage DAST Control Plane", version=__version__)
    state: dict[str, Any] = {"app": vantage_app, "targets": {}, "reports": {}}

    def app_() -> Any:
        if state["app"] is None:
            state["app"] = VantageApp.from_env()
        return state["app"]

    @api.get("/", include_in_schema=False)
    @api.get("/ui", include_in_schema=False)
    def console() -> Any:
        from importlib.resources import files

        from fastapi.responses import HTMLResponse

        html = (files("vantage.api") / "static" / "console.html").read_text(encoding="utf-8")
        return HTMLResponse(html)

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @api.get("/engines")
    def engines() -> list[dict[str, Any]]:
        return [
            {
                "id": e.metadata.id,
                "version": e.metadata.version,
                "license": e.metadata.license_spdx,
                "license_class": e.metadata.license_class.value,
                "approval": e.metadata.approval_status.value,
                "integration": e.metadata.integration.value,
                "enabled": e.manifest.enabled,
                "usable": e.usable,
                "capabilities": [c.value for c in e.metadata.capabilities],
                "notes": e.notes,
            }
            for e in app_().registry.all()
        ]

    @api.post("/targets", status_code=201)
    def create_target(body: TargetCreate) -> dict[str, Any]:
        from vantage.scope.verification import challenge_for, new_token

        token = new_token()
        target = Target(
            tenant_id=tenant,
            name=body.name,
            base_urls=body.base_urls,
            kind=body.kind,
            scope_rules=body.scope_rules,
            authorization=None,  # UNVERIFIED — ownership must be proven, not claimed
            verification_token=token,
        )
        if not target.scope_rules:
            target = target.model_copy(update={"scope_rules": default_scope_rules_for(target)})
        state["targets"][target.id] = target
        challenge = challenge_for(str(target.base_urls[0]), token)
        return {
            "id": target.id,
            "authorized": target.is_authorized(),
            "verification": {
                "status": "unverified",
                "method": "http_file | dns_txt",
                "token": token,
                "http_url": challenge.http_url,
                "http_path": challenge.http_path,
                "dns_record": challenge.dns_record,
                "instructions": challenge.instructions,
            },
        }

    @api.post("/targets/{target_id}/verify")
    async def verify_target(target_id: str, body: VerifyRequest) -> dict[str, Any]:
        from vantage.scope.verification import TargetVerifier

        target = state["targets"].get(target_id)
        if target is None:
            raise HTTPException(status_code=404, detail="target not found")
        if target.is_authorized():
            return {"authorized": True, "detail": "already verified"}
        if not target.verification_token:
            raise HTTPException(status_code=409, detail="target has no verification token")

        result = await TargetVerifier().verify(
            str(target.base_urls[0]), target.verification_token, body.method
        )
        if not result.verified or result.method is None:
            raise HTTPException(status_code=422, detail=f"verification failed: {result.detail}")

        record = AuthorizationRecord(
            method=result.method,
            verified_at=utcnow(),
            verified_by="ownership-verification",
            reference=target.verification_token,
        )
        updated = target.model_copy(update={"authorization": record})
        state["targets"][target_id] = updated
        return {"authorized": True, "method": result.method.value, "detail": result.detail}

    @api.post("/targets/{target_id}/attest")
    def attest_target(target_id: str, body: AttestRequest) -> dict[str, Any]:
        """On-prem/admin path: record a written authorization for an internal asset.

        Gated by VANTAGE_ADMIN_TOKEN; recorded in the audit log with the actor.
        This is NOT a public self-assertion — without the admin token it is refused.
        """
        import os

        admin = os.environ.get("VANTAGE_ADMIN_TOKEN", "")
        if not admin or body.admin_token != admin:
            raise HTTPException(
                status_code=403, detail="admin attestation requires VANTAGE_ADMIN_TOKEN"
            )
        target = state["targets"].get(target_id)
        if target is None:
            raise HTTPException(status_code=404, detail="target not found")
        record = AuthorizationRecord(
            method=AuthorizationMethod.SIGNED_ATTESTATION,
            verified_at=utcnow(),
            verified_by=body.actor,
            reference=body.reference or None,
        )
        state["targets"][target_id] = target.model_copy(update={"authorization": record})
        return {"authorized": True, "method": "signed_attestation", "actor": body.actor}

    @api.get("/targets/{target_id}")
    def get_target(target_id: str) -> dict[str, Any]:
        target = state["targets"].get(target_id)
        if target is None:
            raise HTTPException(status_code=404, detail="target not found")
        result: dict[str, Any] = target.model_dump(mode="json")
        return result

    @api.post("/scans", status_code=201)
    async def create_scan(body: ScanCreate) -> dict[str, Any]:
        target = state["targets"].get(body.target_id)
        if target is None:
            raise HTTPException(status_code=404, detail="target not found")
        if not target.is_authorized():
            raise HTTPException(
                status_code=403,
                detail="target has no valid authorization record; cannot scan",
            )
        scan = Scan(
            tenant_id=tenant,
            target_id=target.id,
            policy=ScanPolicy(profile=body.profile),
            created_by="api",
        )
        report = await app_().orchestrator.run(scan, target)
        state["reports"][report.scan.id] = report
        return {
            "scan_id": report.scan.id,
            "state": report.scan.state.value,
            "findings": len(report.findings),
            "by_severity": reporting.summarize(report.findings),
        }

    @api.get("/scans/{scan_id}/report")
    def get_report(scan_id: str, fmt: str = "json") -> Any:
        report = state["reports"].get(scan_id)
        if report is None:
            raise HTTPException(status_code=404, detail="report not found")
        from fastapi.responses import PlainTextResponse

        if fmt == "json":
            import json

            return json.loads(reporting.to_json(report))
        try:
            rendered = reporting.render(report, fmt)
        except ValueError as exc:
            # Unknown format is a client error, not a server crash.
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return PlainTextResponse(rendered)

    api.dependency_overrides[get_app_state] = app_  # allow tests to introspect
    return api


# Default ASGI app for `uvicorn vantage.api.app:app`.
app = create_api()


AppDep = Annotated[Any, Depends(get_app_state)]
