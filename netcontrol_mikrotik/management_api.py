"""Optional FastAPI routes for tenant-scoped router registration and audit."""
from __future__ import annotations
import inspect
from typing import Any, Callable
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from .registry import RouterRegistry, RouterNotFound
from .onboarding import assess_router_onboarding

class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

class RouterOnboardingAssessment(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    vendor: str | None = Field(default=None, max_length=80)
    model: str | None = Field(default=None, max_length=120)
    firmware: str | None = Field(default=None, max_length=120)
    protocol: str | None = Field(default=None, max_length=80)
    tls_enabled: bool = True
    tls_verify: bool = True


class RouterSiteAssignment(StrictModel):
    site_id: str | None = Field(default=None, min_length=36, max_length=36)


class RouterCreate(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=512)
    tls_ca_file: str | None = Field(default=None, max_length=500)

async def _resolve(v):
    return await v if inspect.isawaitable(v) else v

def _tenant(ctx):
    value = ctx.get("tenant_id") if isinstance(ctx, dict) else getattr(ctx, "tenant_id", None)
    if not value: raise HTTPException(401, "Tenant context is missing")
    return str(value)

def _actor(user):
    if isinstance(user, dict): return str(user.get("id") or user.get("user_id") or "") or None
    return str(getattr(user, "id", "") or "") or None

def build_router_management_router(*, registry: RouterRegistry,
    get_tenant_context: Callable[..., Any], get_current_user: Callable[..., Any],
    authorize_action: Callable[[str, str, str, Any], Any],
    site_exists: Callable[[str, str], bool] | None = None) -> APIRouter:
    router = APIRouter(prefix="/routers", tags=["Router registry"])

    async def authorize(tenant_id, router_id, action, user):
        allowed = await _resolve(authorize_action(tenant_id, router_id, action, user))
        if allowed is False: raise HTTPException(403, "Insufficient permission")

    @router.post("/onboarding/assess")
    async def assess_onboarding(payload: RouterOnboardingAssessment,
                                tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid = _tenant(tenant)
        await authorize(tid, "*", "router.create", user)
        return assess_router_onboarding(**payload.model_dump())

    @router.post("", status_code=201)
    async def create(payload: RouterCreate, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid = _tenant(tenant); await authorize(tid, "*", "router.create", user)
        try:
            return registry.create_router(tenant_id=tid, **payload.model_dump())
        except ValueError as exc: raise HTTPException(409, str(exc)) from exc

    @router.get("")
    async def list_all(tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid = _tenant(tenant); await authorize(tid, "*", "router.read", user)
        return {"items": registry.list_routers(tid)}

    @router.patch("/{router_id}/site")
    async def assign_site(router_id: str, payload: RouterSiteAssignment,
                          tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid = _tenant(tenant)
        await authorize(tid, router_id, "router.update", user)
        try:
            registry.get_router(tid, router_id)
        except RouterNotFound as exc:
            raise HTTPException(404, "Router not found") from exc
        if payload.site_id is not None and site_exists is not None and not site_exists(tid, payload.site_id):
            raise HTTPException(404, "Site not found")
        try:
            return registry.assign_site(tid, router_id, payload.site_id)
        except RouterNotFound as exc:
            raise HTTPException(404, "Router not found") from exc

    @router.delete("/{router_id}", status_code=204)
    async def delete(router_id: str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid = _tenant(tenant); await authorize(tid, router_id, "router.delete", user)
        if not registry.delete_router(tid, router_id): raise HTTPException(404, "Router not found")

    @router.get("/{router_id}/audit")
    async def audit(router_id: str, limit: int = 50, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid = _tenant(tenant); await authorize(tid, router_id, "router.audit.read", user)
        try: registry.get_router(tid, router_id)
        except RouterNotFound as exc: raise HTTPException(404, "Router not found") from exc
        return {"items": registry.list_audit(tid, router_id, limit)}

    return router
