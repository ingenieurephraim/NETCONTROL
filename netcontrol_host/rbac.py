"""Central, fail-closed role and permission policy for NETCONTROL.

Permissions are application policy constants in V0.93.0. They are not yet
customizable per tenant; changing them requires a reviewed application release.
"""
from __future__ import annotations

from types import MappingProxyType

PERMISSION_DESCRIPTIONS = MappingProxyType({
    "router.read": "Consulter les routeurs",
    "router.create": "Enregistrer un routeur",
    "router.monitor": "Consulter la supervision",
    "router.monitor.read": "Lire les mesures de supervision",
    "router.monitor.configure": "Configurer la supervision",
    "dashboard.read": "Consulter le tableau de bord",
    "device.read": "Consulter les appareils",
    "device.block": "Bloquer ou débloquer un appareil",
    "device.qos.manage": "Gérer les limites de débit",
    "alerts.acknowledge": "Accuser réception des alertes",
    "router.audit.read": "Consulter les événements réseau",
    "hotspot.sales.read": "Consulter les ventes hotspot",
    "hotspot.sales.create": "Créer des ventes hotspot",
})

ROLE_PERMISSIONS = MappingProxyType({
    "owner": frozenset({"*"}),
    "admin": frozenset({"*"}),
    "operator": frozenset({
        "router.read", "router.create", "router.monitor", "router.monitor.read",
        "router.monitor.configure", "dashboard.read", "device.read", "device.block",
        "device.qos.manage", "alerts.acknowledge", "router.audit.read",
        "hotspot.sales.read", "hotspot.sales.create",
    }),
    "viewer": frozenset({
        "router.read", "router.monitor.read", "dashboard.read", "device.read",
        "router.audit.read", "hotspot.sales.read",
    }),
    "hotspot_seller": frozenset({"hotspot.sales.read", "hotspot.sales.create"}),
})

ASSIGNABLE_ROLES = frozenset({"admin", "operator", "viewer"})


def permissions_for_role(role: str) -> frozenset[str]:
    """Return effective permissions; unknown roles receive none."""
    return ROLE_PERMISSIONS.get(str(role or ""), frozenset())


def has_permission(role: str, permission: str) -> bool:
    permissions = permissions_for_role(role)
    return "*" in permissions or permission in permissions


def can_assign_role(actor_role: str, target_role: str) -> bool:
    """Only owners may grant admin; neither owner nor seller is assignable."""
    if target_role not in ASSIGNABLE_ROLES:
        return False
    if actor_role == "owner":
        return True
    return actor_role == "admin" and target_role != "admin"


def role_catalog() -> list[dict[str, object]]:
    return [
        {
            "role": role,
            "permissions": sorted(permissions),
            "permission_count": len(PERMISSION_DESCRIPTIONS) if "*" in permissions else len(permissions),
            "all_permissions": "*" in permissions,
        }
        for role, permissions in ROLE_PERMISSIONS.items()
    ]
