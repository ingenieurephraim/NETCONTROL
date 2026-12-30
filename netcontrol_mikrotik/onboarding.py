"""Side-effect-free router onboarding assessment.

This module validates declared connection metadata only. It never opens a socket,
probes a router, stores credentials, or grants capabilities beyond a verified adapter.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .adapters import identify_model, RouterCapabilities

_HOST_LABEL = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?$")


def validate_router_host(host: str) -> bool:
    value = (host or "").strip()
    if not value or any(ch in value for ch in "/\\@?#"):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(_HOST_LABEL.fullmatch(value))


def assess_router_onboarding(*, name: str, host: str, port: int, vendor: str | None,
                             model: str | None, firmware: str | None,
                             protocol: str | None, tls_enabled: bool = True,
                             tls_verify: bool = True) -> dict[str, Any]:
    """Return a conservative checklist without contacting or mutating a router."""
    identity = identify_model(model, vendor_hint=vendor)
    checks = [
        {"id": "name", "ok": bool(name and name.strip()), "required": True,
         "message": "Nom de l'équipement renseigné." if name and name.strip() else "Nom requis."},
        {"id": "host", "ok": validate_router_host(host), "required": True,
         "message": "Adresse hôte valide." if validate_router_host(host) else "Adresse IP ou nom DNS invalide."},
        {"id": "port", "ok": isinstance(port, int) and 1 <= port <= 65535, "required": True,
         "message": "Port valide." if isinstance(port, int) and 1 <= port <= 65535 else "Port hors plage."},
        {"id": "tls", "ok": bool(tls_enabled and tls_verify), "required": True,
         "message": "TLS avec vérification du certificat activé." if tls_enabled and tls_verify
                    else "Activer TLS et la vérification du certificat avant toute connexion."},
        {"id": "model", "ok": bool(identity["management_supported"]), "required": True,
         "message": identity["notes"]},
    ]
    fw = (firmware or "").strip()
    if identity["vendor"] == "MikroTik":
        major = re.match(r"^(\d+)\.", fw)
        fw_ok = bool(major and int(major.group(1)) >= 7)
        checks.append({"id": "firmware", "ok": fw_ok, "required": True,
                       "message": "RouterOS v7 détecté." if fw_ok else "Version RouterOS v7 requise; firmware à confirmer."})
        checks.append({"id": "protocol", "ok": protocol == "routeros-rest", "required": True,
                       "message": "Connecteur REST compatible sélectionné." if protocol == "routeros-rest"
                                  else "Sélectionner le connecteur REST RouterOS v7."})
    else:
        checks.append({"id": "protocol", "ok": False, "required": True,
                       "message": "Aucun connecteur opérationnel validé pour ce fabricant/modèle."})
    ready = all(item["ok"] for item in checks if item["required"])
    return {
        "ready_for_connection": ready,
        "assessment_only": True,
        "network_contacted": False,
        "credentials_requested": False,
        "identity": identity,
        "declared": {"name": name.strip()[:100], "host": host.strip(), "port": port,
                     "vendor": vendor, "model": model, "firmware": fw or None,
                     "protocol": protocol, "tls_enabled": bool(tls_enabled),
                     "tls_verify": bool(tls_verify)},
        "checks": checks,
        "capabilities": identity["capabilities"] if ready else RouterCapabilities().to_dict(),
        "next_step": "Connexion possible après saisie sécurisée des identifiants." if ready
                     else "Corriger les contrôles bloquants; aucune commande ne sera envoyée.",
    }


def assess_zte_f670l_access(*, gateway: str, admin_http: str = "unknown",
                            firmware: str | None = None,
                            operator_authorized: bool = False) -> dict[str, Any]:
    """Build a safe, passive readiness report for a ZTE F670L.

    This is deliberately not a network scanner: it never contacts the modem,
    requests credentials, bypasses operator controls, or enables write actions.
    """
    from .adapters import identify_model

    identity = identify_model("ZXHN F670L", vendor_hint="ZTE")
    gateway_ok = validate_router_host(gateway)
    allowed_states = {"unknown", "reachable", "refused", "timeout", "forbidden"}
    state = admin_http if admin_http in allowed_states else "unknown"
    checks = [
        {"id": "gateway", "ok": gateway_ok,
         "message": "Passerelle valide." if gateway_ok else "Adresse de passerelle invalide."},
        {"id": "admin_http", "ok": state == "reachable",
         "message": {
             "reachable": "Interface Web joignable ; accès administrateur à vérifier.",
             "refused": "Connexion refusée par le modem ou le réseau.",
             "timeout": "Délai dépassé ; vérifier le réseau local et le filtrage.",
             "forbidden": "Interface joignable mais accès interdit par le firmware ou l'opérateur.",
             "unknown": "Accessibilité de l'interface non vérifiée.",
         }[state]},
        {"id": "operator_authorization", "ok": bool(operator_authorized),
         "message": "Accès de gestion autorisé par l'opérateur/propriétaire." if operator_authorized
                    else "Autorisation de gestion à obtenir auprès de CanalBox ou du propriétaire."},
        {"id": "connector_validation", "ok": False,
         "message": "Connecteur ZTE F670L non validé sur ce firmware ; aucune commande ne sera envoyée."},
    ]
    return {
        "model": identity,
        "gateway": gateway.strip() if gateway_ok else None,
        "admin_interface_state": state,
        "firmware": (firmware or "").strip()[:100] or None,
        "operator_authorized": bool(operator_authorized),
        "ready_for_connection": False,
        "assessment_only": True,
        "network_contacted": False,
        "credentials_requested": False,
        "write_actions_enabled": False,
        "capabilities": RouterCapabilities().to_dict(),
        "checks": checks,
        "next_step": "Obtenir de CanalBox l'accès local/API officiellement autorisé et confirmer le firmware exact. Tester ensuite le connecteur en lecture seule.",
    }



def assess_canalbox_portal_capabilities(
    *,
    model: str = "ZTE ZXHN F670L EU",
    portal_access_confirmed: bool = False,
    wifi_24_settings_visible: bool = False,
    wifi_5_settings_visible: bool = False,
    dhcp_pool_visible: bool = False,
    dhcp_static_reservation_visible: bool = False,
    official_api_documented: bool = False,
    operator_authorized_api_access: bool = False,
) -> dict[str, Any]:
    """Assess only CanalBox portal features explicitly observed by an operator.

    This function does not log in to CanalBox, store account/device identifiers,
    call undocumented endpoints, or send configuration changes. Portal UI
    observations are not treated as proof of a public or partner API.
    """
    model_name = (model or "").strip()[:100] or "ZTE ZXHN F670L EU"
    portal_ok = bool(portal_access_confirmed)
    wifi24 = bool(portal_ok and wifi_24_settings_visible)
    wifi5 = bool(portal_ok and wifi_5_settings_visible)
    dhcp_pool = bool(portal_ok and dhcp_pool_visible)
    reservation = bool(portal_ok and dhcp_static_reservation_visible)
    api_ready = bool(official_api_documented and operator_authorized_api_access)

    checks = [
        {
            "id": "portal_access",
            "ok": portal_ok,
            "message": "Accès au portail client confirmé." if portal_ok
                       else "Accès au portail client non confirmé.",
        },
        {
            "id": "wifi_24",
            "ok": wifi24,
            "message": "Réglages Wi-Fi 2,4 GHz visibles dans le portail." if wifi24
                       else "Réglages Wi-Fi 2,4 GHz non confirmés.",
        },
        {
            "id": "wifi_5",
            "ok": wifi5,
            "message": "Réglages Wi-Fi 5 GHz visibles dans le portail." if wifi5
                       else "Réglages Wi-Fi 5 GHz non confirmés.",
        },
        {
            "id": "dhcp_pool",
            "ok": dhcp_pool,
            "message": "Paramètres de plage DHCP visibles dans le portail." if dhcp_pool
                       else "Paramètres de plage DHCP non confirmés.",
        },
        {
            "id": "dhcp_static_reservation",
            "ok": reservation,
            "message": "Formulaire de réservation DHCP IP/MAC visible." if reservation
                       else "Réservation DHCP fixe non confirmée.",
        },
        {
            "id": "official_api",
            "ok": api_ready,
            "message": "API officielle documentée et accès autorisé confirmés." if api_ready
                       else "API officielle et autorisation d'intégration non confirmées.",
        },
    ]
    return {
        "provider": "CanalBox",
        "model": model_name,
        "assessment_only": True,
        "portal_ui_observed": {
            "access_confirmed": portal_ok,
            "wifi_24_settings": wifi24,
            "wifi_5_settings": wifi5,
            "dhcp_pool_settings": dhcp_pool,
            "dhcp_static_reservation_form": reservation,
        },
        "api_integration": {
            "documented": bool(official_api_documented),
            "operator_authorized": bool(operator_authorized_api_access),
            "ready": api_ready,
        },
        "capabilities": {
            "portal_wifi_24_configuration": wifi24,
            "portal_wifi_5_configuration": wifi5,
            "portal_dhcp_pool_configuration": dhcp_pool,
            "portal_dhcp_static_reservation": reservation,
            "discover_connected_devices": False,
            "block_device": False,
            "per_device_bandwidth_limit": False,
            "hotspot_management": False,
            "programmatic_portal_control": api_ready,
        },
        "network_contacted": False,
        "portal_login_attempted": False,
        "credentials_requested": False,
        "configuration_changed": False,
        "undocumented_api_used": False,
        "ready_for_programmatic_integration": api_ready,
        "checks": checks,
        "next_step": (
            "Implémenter un adaptateur uniquement à partir de la documentation API officielle "
            "et d'un accès explicitement autorisé."
            if api_ready else
            "Demander à CanalBox la documentation/API officielle et les conditions d'accès. "
            "En attendant, conserver ces fonctions comme opérations manuelles du portail."
        ),
    }
