"""One-shot, read-only LAN neighbor discovery for a NETCONTROL local agent.

Required environment variables:
  NETCONTROL_API_URL, NETCONTROL_AGENT_ID, NETCONTROL_AGENT_SECRET

Reads only the local OS neighbor cache. No subnet scans, host probes,
router credentials, or network configuration changes are performed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .agent_client import AgentClient


def run_discovery(env: dict[str, str] | None = None) -> dict:
    values = os.environ if env is None else env
    api_url = values.get("NETCONTROL_API_URL", "").strip()
    agent_id = values.get("NETCONTROL_AGENT_ID", "").strip()
    secret = values.get("NETCONTROL_AGENT_SECRET", "").strip()
    missing = [
        name for name, value in (
            ("NETCONTROL_API_URL", api_url),
            ("NETCONTROL_AGENT_ID", agent_id),
            ("NETCONTROL_AGENT_SECRET", secret),
        ) if not value
    ]
    if missing:
        raise ValueError("Variables requises absentes : " + ", ".join(missing))
    if not api_url.startswith("https://"):
        raise ValueError("NETCONTROL_API_URL doit utiliser HTTPS.")
    return AgentClient(api_url, agent_id, secret).discover_local_network()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rapporter les voisins déjà présents dans le cache LAN (lecture seule)."
    )
    parser.add_argument("--json", action="store_true", help="Afficher le résultat en JSON.")
    args = parser.parse_args(argv)
    try:
        result = run_discovery()
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        # Avoid printing HTTP exception payloads or request headers that may
        # contain authentication material.
        print(f"Échec de la découverte NETCONTROL ({type(exc).__name__}).", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("NETCONTROL — découverte LAN terminée")
        print(f"Appareils rapportés : {result.get('devices_received', 0)}")
        print("Source : cache local ARP/voisins ; aucune sonde réseau.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
