"""
Phase 2 Alertmanager Adapter supporting Alertmanager v2 API + SQLite state tracking.
Strictly preserves separation between:
  - source_state (Prometheus FIRING / RESOLVED)
  - ack_state (UNACKNOWLEDGED / ACKNOWLEDGED)
  - silence_state (NONE / SILENCED)
Never marks a FIRING alert as RESOLVED because of operator acknowledgement or silence.
"""

import time
from typing import Any, Callable, Dict, List, Optional
import uuid

from src.integrations.alertmanager.client import AlertmanagerHTTPClient
from src.integrations.alertmanager.models import group_alerts, utc_rfc3339_offset
from src.integrations.base import (
    AdapterCapability,
    AdapterHealthStatus,
    BaseIntegrationAdapter,
    HealthCheckResult,
    OperationRequest,
    OperationResult,
)
from src.services.job_service import JobService
from src.services.persistence import CloudForgeStore
from src.utils.errors import NotFoundError, ValidationError
from src.utils.provenance import utc_now_iso


class AlertmanagerAdapter(BaseIntegrationAdapter):
    """Unified Alertmanager v2 alerting, acknowledgement, and silence adapter."""

    name = "alertmanager"

    def __init__(
        self,
        store: CloudForgeStore,
        job_service: JobService,
        mode_fn: Callable[[], str],
        am_url_fn: Callable[[], str],
        client: Optional[AlertmanagerHTTPClient] = None,
    ):
        super().__init__(store=store, job_service=job_service, mode_fn=mode_fn)
        self.am_url_fn = am_url_fn
        self.client = client or AlertmanagerHTTPClient(timeout_s=2.0)

    def validate_configuration(self) -> Dict[str, Any]:
        url = (self.am_url_fn() or "").strip()
        mode = self.current_mode()
        valid = (not url and mode == "local_simulated") or url.startswith(("http://", "https://"))
        return {"integration": self.name, "mode": mode, "alertmanager_url": url, "valid": valid}

    def health_check(self) -> HealthCheckResult:
        t0 = time.perf_counter()
        mode = self.current_mode()
        url = (self.am_url_fn() or "").strip()
        if not url:
            lat = (time.perf_counter() - t0) * 1000.0
            if mode == "local_simulated":
                return HealthCheckResult(
                    self.name, AdapterHealthStatus.SIMULATED, mode, "ALERTMANAGER_URL unset (local silence model active)", latency_ms=lat
                )
            return HealthCheckResult(
                self.name, AdapterHealthStatus.MISCONFIGURED, mode, "ALERTMANAGER_URL must be configured in live mode", latency_ms=lat, error_classification="MISCONFIGURED"
            )
        if not url.startswith(("http://", "https://")):
            return HealthCheckResult(
                self.name, AdapterHealthStatus.MISCONFIGURED, mode, f"Invalid Alertmanager URL scheme: {url}", latency_ms=(time.perf_counter() - t0) * 1000.0, error_classification="MISCONFIGURED"
            )
        try:
            lat = self.client.check_health(url)
            return HealthCheckResult(self.name, AdapterHealthStatus.LIVE, mode, f"{url} healthy (HTTP 200)", latency_ms=lat)
        except Exception as exc:
            lat = (time.perf_counter() - t0) * 1000.0
            if mode == "local_simulated":
                return HealthCheckResult(self.name, AdapterHealthStatus.SIMULATED, mode, f"{url} unreachable (local simulation active): {type(exc).__name__}", latency_ms=lat)
            return HealthCheckResult(self.name, AdapterHealthStatus.UNAVAILABLE, mode, f"{url} unreachable ({str(exc)[:100]})", latency_ms=lat, error_classification=type(exc).__name__)

    def get_capabilities(self) -> List[AdapterCapability]:
        return [
            AdapterCapability("health", "Inspect Alertmanager connectivity", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("list_alerts", "List, filter, and group alerts preserving source/ack/silence state", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("alert_status", "Inspect alert status detail", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("list_silences", "List active Alertmanager silences", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("create_silence", "Create Alertmanager silence without altering source_state", "alerts:ack_silence", mutating=True),
            AdapterCapability("delete_silence", "Expire/delete Alertmanager silence without altering source_state", "alerts:ack_silence", mutating=True),
            AdapterCapability("acknowledge_alert", "Acknowledge firing alert in CloudForge (distinct from silence & source_state)", "alerts:ack_silence", mutating=True),
            AdapterCapability("list_receivers", "Inspect configured Alertmanager notification receivers", "monitoring:read", auto_retry_safe=True),
        ]

    def execute_operation(self, req: OperationRequest) -> OperationResult:
        cap = self.get_capability(req.operation)
        self.enforce_authorization_and_approval(req, cap)
        mode = self.current_mode()
        exec_mode = "LIVE" if mode == "live" else "SIMULATED"
        prov = "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED"
        url = (self.am_url_fn() or "").strip()
        t0 = time.perf_counter()

        try:
            op = req.operation
            target = req.params.get("alert_id") or req.params.get("silence_id") or req.params.get("alert_name")
            if op == "health":
                data = self.health_check().to_dict()
            elif op == "list_alerts":
                sev_filter = req.params.get("severity")
                state_filter = req.params.get("source_state")
                group_by = req.params.get("group_by")
                if mode == "live" and url:
                    raw = self.client.list_alerts(url)
                    alerts = [
                        {
                            "alert_name": (a.get("labels") or {}).get("alertname"),
                            "severity": (a.get("labels") or {}).get("severity", "warning"),
                            "source_state": "FIRING" if (a.get("status") or {}).get("state") == "active" else "RESOLVED",
                            "silence_state": "SILENCED" if (a.get("status") or {}).get("silencedBy") else "NONE",
                            "silenced_by": (a.get("status") or {}).get("silencedBy") or [],
                            "labels": a.get("labels") or {},
                        }
                        for a in raw
                    ]
                else:
                    with self.store.connect() as conn:
                        alerts = [dict(r) for r in conn.execute("SELECT * FROM monitoring_alerts ORDER BY fired_at DESC").fetchall()]
                if sev_filter:
                    alerts = [a for a in alerts if a.get("severity") == sev_filter]
                if state_filter:
                    alerts = [a for a in alerts if a.get("source_state") == state_filter]
                data = {"alerts": alerts, "grouped": group_alerts(alerts, group_by) if group_by else None, "count": len(alerts)}
            elif op == "alert_status":
                aid = req.params.get("alert_id")
                with self.store.connect() as conn:
                    row = conn.execute("SELECT * FROM monitoring_alerts WHERE id = ?", (aid,)).fetchone()
                if not row:
                    raise NotFoundError(f"Alert '{aid}' not found.")
                data = dict(row)
            elif op == "list_silences":
                if mode == "live" and url:
                    silences = self.client.list_silences(url)
                else:
                    with self.store.connect() as conn:
                        silences = [
                            {
                                "id": r["alertmanager_silence_id"],
                                "alert_id": r["id"],
                                "alert_name": r["alert_name"],
                                "state": "active" if (r["silence_expires_at"] or 0) > time.time() else "expired",
                                "expires_at": r["silence_expires_at"],
                            }
                            for r in conn.execute("SELECT id, alert_name, alertmanager_silence_id, silence_expires_at FROM monitoring_alerts WHERE silence_state = 'SILENCED'").fetchall()
                        ]
                data = {"silences": silences}
            elif op == "create_silence":
                aid = req.params.get("alert_id")
                mins = int(req.params.get("duration_minutes", 30))
                comment = req.params.get("comment") or "Operator silence"
                alert_name = req.params.get("alert_name")
                with self.store.connect(immediate=True) as conn:
                    row = conn.execute("SELECT * FROM monitoring_alerts WHERE id = ?", (aid,)).fetchone() if aid else None
                    if aid and not row:
                        raise NotFoundError(f"Alert '{aid}' not found.")
                    if row and row["source_state"] != "FIRING":
                        raise ValidationError("Only FIRING alerts can be silenced.")
                    effective_name = row["alert_name"] if row else alert_name
                    if not effective_name:
                        raise ValidationError("alert_id or alert_name is required to create a silence.")
                    if mode == "live" and url:
                        sid = self.client.create_silence(
                            url,
                            matchers=[{"name": "alertname", "value": effective_name, "isRegex": False}],
                            duration_minutes=mins,
                            created_by=req.actor.username,
                            comment=comment,
                        )
                    else:
                        sid = f"sil-{uuid.uuid4().hex[:10]}"
                    if row:
                        conn.execute(
                            "UPDATE monitoring_alerts SET silence_state = 'SILENCED', alertmanager_silence_id = ?, silence_expires_at = ? WHERE id = ?",
                            (sid, time.time() + max(1, mins) * 60, row["id"]),
                        )
                data = {
                    "silence_id": sid,
                    "alert_name": effective_name,
                    "source_state": row["source_state"] if row else "FIRING",
                    "silence_state": "SILENCED",
                    "ends_at": utc_rfc3339_offset(mins),
                }
            elif op == "delete_silence":
                sid = req.params.get("silence_id")
                if not sid:
                    raise ValidationError("silence_id is required.")
                if mode == "live" and url:
                    self.client.delete_silence(url, sid)
                with self.store.connect(immediate=True) as conn:
                    conn.execute(
                        "UPDATE monitoring_alerts SET silence_state = 'NONE', silence_expires_at = NULL WHERE alertmanager_silence_id = ?",
                        (sid,),
                    )
                data = {"silence_id": sid, "silence_state": "NONE", "expired": True}
            elif op == "acknowledge_alert":
                aid = req.params.get("alert_id")
                note = req.params.get("ack_note") or "Operator acknowledged"
                with self.store.connect(immediate=True) as conn:
                    row = conn.execute("SELECT * FROM monitoring_alerts WHERE id = ?", (aid,)).fetchone()
                    if not row:
                        raise NotFoundError(f"Alert '{aid}' not found.")
                    if row["source_state"] != "FIRING":
                        raise ValidationError("Only FIRING alerts can be acknowledged.")
                    conn.execute(
                        "UPDATE monitoring_alerts SET ack_state = 'ACKNOWLEDGED', acknowledged_by = ?, ack_note = ?, acknowledged_at = ? WHERE id = ?",
                        (req.actor.user_id, note, utc_now_iso(), aid),
                    )
                data = {"alert_id": aid, "source_state": row["source_state"], "ack_state": "ACKNOWLEDGED"}
            elif op == "list_receivers":
                if mode == "live" and url:
                    st = self.client.get_status(url)
                    receivers = st.get("config", {}).get("receivers") or []
                    if not receivers and "original" in (st.get("config") or {}):
                        receivers = [{"raw_config_present": True}]
                else:
                    receivers = [{"name": "cloudforge-sre-oncall (simulated)"}, {"name": "cloudforge-secops (simulated)"}]
                data = {"receivers": receivers}
            else:
                raise ValidationError(f"Unhandled Alertmanager operation '{op}'.")

            res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            self.record_operation_audit(req, cap, res, target_resource=str(target) if target else url)
            return res
        except Exception as exc:
            err_res = OperationResult(self.name, req.operation, "FAILED", exec_mode, prov, {"error": str(exc)}, error_classification=type(exc).__name__, duration_ms=(time.perf_counter() - t0) * 1000.0)
            self.record_operation_audit(req, cap, err_res, target_resource=req.params.get("alert_id") or url, details={"error": str(exc)})
            raise
