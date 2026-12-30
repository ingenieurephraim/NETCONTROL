"""FastAPI adapter for NETCONTROL's MikroTik connector.

The host application must inject tenant, user, authorization, and router-secret
resolution. This module intentionally has no endpoint that accepts router URLs
or credentials from a client.
"""
from __future__ import annotations

import inspect
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, status
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

from .connector import CapabilityError, MikroTikConnector, RouterOSAPIError
from .devices import DeviceInventoryStore


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DeviceRequest(StrictModel):
    device_ip: IPvAnyAddress

    @field_validator("device_ip")
    @classmethod
    def ipv4_only(cls, value):
        if value.version != 4:
            raise ValueError("Only IPv4 device policies are supported")
        if value.is_unspecified or value.is_multicast or value.is_loopback:
            raise ValueError("Invalid managed-device IP address")
        return value


class BandwidthRequest(DeviceRequest):
    download_mbps: float = Field(gt=0, le=100000)
    upload_mbps: float = Field(gt=0, le=100000)


class BatchBandwidthRequest(StrictModel):
    devices: list[BandwidthRequest] = Field(min_length=1, max_length=100)

    @field_validator("devices")
    @classmethod
    def unique_device_ips(cls, value):
        ips = [str(item.device_ip) for item in value]
        if len(ips) != len(set(ips)):
            raise ValueError("Duplicate device IP addresses are not allowed")
        return value


async def _resolve(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def _run_connector(method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run the synchronous httpx connector off the event loop."""
    return await run_in_threadpool(method, *args, **kwargs)


def _tenant_id(context: Any) -> str:
    value = context.get("tenant_id") if isinstance(context, dict) else getattr(context, "tenant_id", None)
    if not value:
        raise HTTPException(status_code=401, detail="Tenant context is missing")
    return str(value)


def _raise_api_error(exc: Exception) -> None:
    if isinstance(exc, CapabilityError):
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if isinstance(exc, RouterOSAPIError):
        raise HTTPException(status_code=502, detail="RouterOS operation failed") from exc
    if isinstance(exc, ValueError):
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    raise exc


def build_routeros_router(
    *,
    get_tenant_context: Callable[..., Any],
    get_current_user: Callable[..., Any],
    resolve_connector: Callable[[str, str], Any],
    authorize_action: Callable[[str, str, str, Any], Any],
    inventory_store: DeviceInventoryStore | None = None,
) -> APIRouter:
    """Build tenant-scoped routes using host application's auth and secret store.

    ``resolve_connector(tenant_id, router_id)`` must return a configured
    ``MikroTikConnector`` for a router owned by that tenant, or None. It must
    obtain credentials from a server-side secret store, never request data.
    ``authorize_action(tenant_id, router_id, action, user)`` must enforce RBAC
    and may be synchronous or asynchronous.
    """
    router = APIRouter(prefix="/routers/{router_id}/mikrotik", tags=["MikroTik"])

    async def context_for(router_id: str, action: str, tenant: Any, user: Any) -> MikroTikConnector:
        tenant_id = _tenant_id(tenant)
        allowed = await _resolve(authorize_action(tenant_id, router_id, action, user))
        if allowed is False:
            raise HTTPException(status_code=403, detail="Insufficient permission")
        connector = await _resolve(resolve_connector(tenant_id, router_id))
        if connector is None or not isinstance(connector, MikroTikConnector):
            raise HTTPException(status_code=404, detail="Router not found")
        return connector

    @router.post("/connection-check")
    async def connection_check(router_id: str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "router.read", tenant, user)
        try:
            return await _run_connector(connector.verify_connection)
        except Exception as exc:
            _raise_api_error(exc)

    @router.get("/health")
    async def health(router_id: str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "router.read", tenant, user)
        try:
            return await _run_connector(connector.health)
        except Exception as exc:
            _raise_api_error(exc)

    @router.get("/capabilities")
    async def capabilities(router_id: str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "router.read", tenant, user)
        try:
            return await _run_connector(connector.capabilities)
        except Exception as exc:
            _raise_api_error(exc)

    @router.get("/devices/discover")
    async def discover_devices(router_id: str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "device.read", tenant, user)
        try:
            devices = await _run_connector(connector.discover_devices)
            if inventory_store is not None:
                items = await run_in_threadpool(inventory_store.record_snapshot, _tenant_id(tenant), router_id, devices)
                return {"items": items, "discovered": len(devices), "source": "routeros_arp_dhcp"}
            return {"items": devices, "discovered": len(devices), "source": "routeros_arp_dhcp"}
        except Exception as exc:
            _raise_api_error(exc)

    @router.get("/devices")
    async def list_devices(router_id: str, limit: int = 500, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        await context_for(router_id, "device.read", tenant, user)
        if inventory_store is None:
            raise HTTPException(status_code=501, detail="Device inventory storage is not configured")
        items = await run_in_threadpool(inventory_store.list_devices, _tenant_id(tenant), router_id, limit)
        return {"items": items}

    @router.get("/events")
    async def list_device_events(router_id: str, limit: int = 100, unacknowledged_only: bool = False,
                                 tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        await context_for(router_id, "device.read", tenant, user)
        if inventory_store is None:
            raise HTTPException(status_code=501, detail="Device inventory storage is not configured")
        items = await run_in_threadpool(inventory_store.list_events, _tenant_id(tenant), router_id,
                                        limit=limit, unacknowledged_only=unacknowledged_only)
        return {"items": items, "count": len(items)}

    @router.post("/events/{event_id}/acknowledge")
    async def acknowledge_device_event(router_id: str, event_id: str,
                                       tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        await context_for(router_id, "alerts.acknowledge", tenant, user)
        if inventory_store is None:
            raise HTTPException(status_code=501, detail="Device inventory storage is not configured")
        changed = await run_in_threadpool(inventory_store.acknowledge_event,
                                           _tenant_id(tenant), router_id, event_id)
        if not changed:
            raise HTTPException(status_code=404, detail="Event not found or already acknowledged")
        return {"acknowledged": True, "event_id": event_id}

    @router.get("/devices/{mac_address}/history")
    async def device_history(router_id: str, mac_address: str, limit: int = 100, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        await context_for(router_id, "device.read", tenant, user)
        if inventory_store is None:
            raise HTTPException(status_code=501, detail="Device inventory storage is not configured")
        try:
            items = await run_in_threadpool(inventory_store.history, _tenant_id(tenant), router_id, mac_address, limit)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"items": items}

    @router.post("/devices/block", status_code=status.HTTP_200_OK)
    async def block(router_id: str, payload: DeviceRequest, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "device.block", tenant, user)
        try:
            return await _run_connector(connector.block_device, str(payload.device_ip))
        except Exception as exc:
            _raise_api_error(exc)

    @router.post("/devices/unblock")
    async def unblock(router_id: str, payload: DeviceRequest, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "device.block", tenant, user)
        try:
            return await _run_connector(connector.unblock_device, str(payload.device_ip))
        except Exception as exc:
            _raise_api_error(exc)

    @router.get("/devices/bandwidth")
    async def list_bandwidth(router_id: str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "device.qos.manage", tenant, user)
        try:
            items = await _run_connector(connector.list_bandwidth_limits)
            return {"items": items, "count": len(items), "source": "routeros_simple_queues"}
        except Exception as exc:
            _raise_api_error(exc)

    @router.put("/devices/bandwidth")
    async def set_bandwidth(router_id: str, payload: BandwidthRequest, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "device.qos.manage", tenant, user)
        try:
            return await _run_connector(
                connector.set_bandwidth_limit, str(payload.device_ip),
                download_mbps=payload.download_mbps, upload_mbps=payload.upload_mbps,
            )
        except Exception as exc:
            _raise_api_error(exc)

    @router.post("/devices/bandwidth/batch")
    async def set_bandwidth_batch(router_id: str, payload: BatchBandwidthRequest, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "device.qos.manage", tenant, user)
        results = []
        for device in payload.devices:
            try:
                result = await _run_connector(
                    connector.set_bandwidth_limit, str(device.device_ip),
                    download_mbps=device.download_mbps, upload_mbps=device.upload_mbps,
                )
                results.append({"device_ip": str(device.device_ip), "success": True, "result": result})
            except Exception as exc:
                if isinstance(exc, (CapabilityError, RouterOSAPIError, ValueError)):
                    results.append({"device_ip": str(device.device_ip), "success": False, "error": str(exc)[:200]})
                else:
                    raise
        succeeded = sum(1 for item in results if item["success"])
        return {"items": results, "count": len(results), "succeeded": succeeded,
                "failed": len(results) - succeeded}

    @router.delete("/devices/{device_ip}/bandwidth")
    async def remove_bandwidth(router_id: str, device_ip: str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        connector = await context_for(router_id, "device.qos.manage", tenant, user)
        try:
            return await _run_connector(connector.remove_bandwidth_limit, device_ip)
        except Exception as exc:
            _raise_api_error(exc)

    return router
