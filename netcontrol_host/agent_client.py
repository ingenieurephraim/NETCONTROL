"""Small outbound-only heartbeat client for a customer-site agent."""
from __future__ import annotations
import time
import httpx

class AgentClient:
    def __init__(self, api_url: str, agent_id: str, secret: str, timeout: float = 10.0):
        self.api_url = api_url.rstrip("/")
        self.agent_id = agent_id
        self.secret = secret
        self.timeout = timeout
        self.sequence = 0

    def heartbeat(self, version: str = "0.1.0") -> dict:
        self.sequence += 1
        response = httpx.post(self.api_url + "/agents/heartbeat",
            headers={"Authorization": "Bearer " + self.secret},
            json={"agent_id": self.agent_id, "sequence": self.sequence,
                  "sent_at": int(time.time()), "version": version}, timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def discover_and_report(self, devices: list[dict]) -> dict:
        """Report read-only LAN neighbors using the same monotonic sequence."""
        self.sequence += 1
        response = httpx.post(self.api_url + "/agents/discovery",
            headers={"Authorization": "Bearer " + self.secret},
            json={"agent_id": self.agent_id, "sequence": self.sequence,
                  "sent_at": int(time.time()), "devices": devices}, timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def report_diagnostics(self, diagnostics: dict) -> dict:
        """Upload a bounded read-only host snapshot over HTTPS/API transport."""
        self.sequence += 1
        response = httpx.post(self.api_url + "/agents/diagnostics",
            headers={"Authorization": "Bearer " + self.secret},
            json={"agent_id": self.agent_id, "sequence": self.sequence,
                  "sent_at": int(time.time()), "diagnostics": diagnostics}, timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def collect_and_report_diagnostics(self) -> dict:
        from netcontrol_host.agent_diagnostics import collect_host_diagnostics
        return self.report_diagnostics(collect_host_diagnostics())

    def discover_local_network(self) -> dict:
        """Read the local OS neighbor cache and report known neighbors (Windows/Linux)."""
        from netcontrol_host.discovery import discover_neighbors
        return self.discover_and_report(discover_neighbors())
