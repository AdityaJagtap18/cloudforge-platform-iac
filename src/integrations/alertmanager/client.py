"""Official Alertmanager v2 HTTP API client."""

import time
from typing import Any, Dict, List

import requests

from src.integrations.alertmanager.models import utc_rfc3339_offset
from src.utils.errors import ExternalIntegrationError, ValidationError


class AlertmanagerHTTPClient:
    """HTTP client over Alertmanager v2 status, alerts, and silences APIs."""

    def __init__(self, timeout_s: float = 2.0):
        self.timeout_s = float(timeout_s)

    def check_health(self, base_url: str) -> float:
        t0 = time.perf_counter()
        try:
            resp = requests.get(f"{base_url.rstrip('/')}/-/healthy", timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Alertmanager health check failed: {type(exc).__name__}: {exc}") from exc
        if resp.status_code != 200:
            raise ExternalIntegrationError(f"Alertmanager /-/healthy returned HTTP {resp.status_code}")
        return (time.perf_counter() - t0) * 1000.0

    def get_status(self, base_url: str) -> Dict[str, Any]:
        try:
            resp = requests.get(f"{base_url.rstrip('/')}/api/v2/status", timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Alertmanager /api/v2/status failed: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            raise ExternalIntegrationError(f"Alertmanager /api/v2/status returned HTTP {resp.status_code}")
        return dict(resp.json() or {})

    def list_alerts(self, base_url: str, active: bool = True, silenced: bool = True) -> List[Dict[str, Any]]:
        try:
            resp = requests.get(
                f"{base_url.rstrip('/')}/api/v2/alerts",
                params={"active": str(active).lower(), "silenced": str(silenced).lower()},
                timeout=self.timeout_s,
            )
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Alertmanager /api/v2/alerts failed: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            raise ExternalIntegrationError(f"Alertmanager /api/v2/alerts returned HTTP {resp.status_code}")
        return list(resp.json() or [])

    def list_silences(self, base_url: str) -> List[Dict[str, Any]]:
        try:
            resp = requests.get(f"{base_url.rstrip('/')}/api/v2/silences", timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Alertmanager /api/v2/silences failed: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            raise ExternalIntegrationError(f"Alertmanager /api/v2/silences returned HTTP {resp.status_code}")
        return list(resp.json() or [])

    def create_silence(
        self,
        base_url: str,
        matchers: List[Dict[str, Any]],
        duration_minutes: int,
        created_by: str,
        comment: str,
    ) -> str:
        if not matchers:
            raise ValidationError("At least one Alertmanager silence matcher is required.")
        payload = {
            "matchers": matchers,
            "startsAt": utc_rfc3339_offset(0),
            "endsAt": utc_rfc3339_offset(max(1, int(duration_minutes))),
            "createdBy": created_by,
            "comment": comment or "Operator silence via CloudForge-IaC",
        }
        try:
            resp = requests.post(f"{base_url.rstrip('/')}/api/v2/silences", json=payload, timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Alertmanager POST /api/v2/silences failed: {type(exc).__name__}") from exc
        if resp.status_code not in (200, 201):
            raise ExternalIntegrationError(f"Alertmanager create_silence returned HTTP {resp.status_code}: {resp.text[:160]}")
        body = resp.json() or {}
        sid = body.get("silenceID")
        if not sid:
            raise ExternalIntegrationError("Alertmanager create_silence did not return silenceID.")
        return str(sid)

    def delete_silence(self, base_url: str, silence_id: str) -> None:
        if not (silence_id or "").strip():
            raise ValidationError("silence_id is required.")
        try:
            resp = requests.delete(f"{base_url.rstrip('/')}/api/v2/silence/{silence_id.strip()}", timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Alertmanager DELETE silence failed: {type(exc).__name__}") from exc
        if resp.status_code not in (200, 204):
            raise ExternalIntegrationError(f"Alertmanager delete_silence returned HTTP {resp.status_code}: {resp.text[:160]}")
