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
