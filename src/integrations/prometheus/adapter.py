"""
Phase 2 Prometheus Adapter supporting HTTP /api/v1/* queries & local SQLite replay.
Never fabricates LIVE metrics when Prometheus is unreachable.
"""

import os
import time
from typing import Any, Callable, Dict, List, Optional
import yaml

from src.integrations.base import (
    AdapterCapability,
    AdapterHealthStatus,
    BaseIntegrationAdapter,
    HealthCheckResult,
    OperationRequest,
    OperationResult,
)
from src.integrations.prometheus.client import PrometheusHTTPClient
from src.services.job_service import JobService
from src.services.persistence import CloudForgeStore
from src.utils.errors import ValidationError


class PrometheusAdapter(BaseIntegrationAdapter):
    """Unified Prometheus observability adapter."""

    name = "prometheus"

    def __init__(
        self,
        store: CloudForgeStore,
        job_service: JobService,
        mode_fn: Callable[[], str],
        prom_url_fn: Callable[[], str],
        client: Optional[PrometheusHTTPClient] = None,
    ):
        super().__init__(store=store, job_service=job_service, mode_fn=mode_fn)
        self.prom_url_fn = prom_url_fn
        self.client = client or PrometheusHTTPClient(timeout_s=2.0)

    def validate_configuration(self) -> Dict[str, Any]:
        url = (self.prom_url_fn() or "").strip()
        return {
            "integration": self.name,
            "mode": self.current_mode(),
            "prometheus_url": url,
            "valid": url.startswith(("http://", "https://")),
        }

    def health_check(self) -> HealthCheckResult:
        t0 = time.perf_counter()
        mode = self.current_mode()
        url = (self.prom_url_fn() or "").strip()
        if not url.startswith(("http://", "https://")):
            return HealthCheckResult(
                self.name, AdapterHealthStatus.MISCONFIGURED, mode, f"Invalid Prometheus URL scheme: {url}", latency_ms=(time.perf_counter() - t0) * 1000.0, error_classification="MISCONFIGURED"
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
            AdapterCapability("health", "Check Prometheus /-/healthy readiness", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("instant_query", "Execute PromQL instant query (/api/v1/query)", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("range_query", "Execute PromQL range query (/api/v1/query_range)", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("targets", "Inspect active and dropped Prometheus scrape targets", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("rules", "Inspect alerting and recording rules", "monitoring:read", auto_retry_safe=True),
            AdapterCapability("alerts", "Inspect currently evaluating Prometheus alerts", "monitoring:read", auto_retry_safe=True),
        ]

    def execute_operation(self, req: OperationRequest) -> OperationResult:
        cap = self.get_capability(req.operation)
        self.enforce_authorization_and_approval(req, cap)
        mode = self.current_mode()
        exec_mode = "LIVE" if mode == "live" else "SIMULATED"
        prov = "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED"
        url = (self.prom_url_fn() or "").strip()
        t0 = time.perf_counter()

        try:
            op = req.operation
            if op == "health":
                data = self.health_check().to_dict()
            elif op == "instant_query":
                promql = req.params.get("query", "")
                if mode == "live":
                    qr = self.client.instant_query(url, promql, eval_time=req.params.get("time"))
                    data = {"query": qr.promql, "resultType": qr.result_type, "result": qr.result, "query_duration_ms": qr.query_duration_ms}
                else:
                    data = self._sim_instant_query(promql)
            elif op == "range_query":
                promql = req.params.get("query", "")
                start = req.params.get("start", str(int(time.time() - 900)))
                end = req.params.get("end", str(int(time.time())))
                step = req.params.get("step", "30s")
                if mode == "live":
                    qr = self.client.range_query(url, promql, start, end, step)
                    data = {"query": qr.promql, "resultType": qr.result_type, "result": qr.result, "query_duration_ms": qr.query_duration_ms}
                else:
                    data = self._sim_range_query(promql)
            elif op == "targets":
                if mode == "live":
                    raw_t = self.client.list_targets(url)
                    data = {
                        "activeTargets": [
                            {
                                "job": (t.get("labels") or {}).get("job"),
                                "instance": (t.get("labels") or {}).get("instance"),
                                "health": t.get("health"),
                                "lastScrape": t.get("lastScrape"),
                                "lastError": t.get("lastError"),
                            }
                            for t in raw_t["activeTargets"]
                        ],
                        "dropped_count": len(raw_t["droppedTargets"]),
                    }
                else:
                    data = {"activeTargets": self._sim_targets_from_yaml(), "dropped_count": 0}
            elif op == "rules":
                if mode == "live":
                    data = {"groups": self.client.list_rules(url)}
                else:
                    data = {"groups": self._sim_rules_from_yaml()}
            elif op == "alerts":
                if mode == "live":
                    data = {"alerts": self.client.list_alerts(url)}
                else:
                    with self.store.connect() as conn:
                        rows = [dict(r) for r in conn.execute("SELECT alert_name, severity, current_value, threshold, source_state, fired_at FROM monitoring_alerts").fetchall()]
                    data = {"alerts": rows}
            else:
                raise ValidationError(f"Unhandled Prometheus operation '{op}'.")

            res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            self.record_operation_audit(req, cap, res, target_resource=url)
            return res
        except Exception as exc:
            err_res = OperationResult(self.name, req.operation, "FAILED", exec_mode, prov, {"error": str(exc)}, error_classification=type(exc).__name__, duration_ms=(time.perf_counter() - t0) * 1000.0)
            self.record_operation_audit(req, cap, err_res, target_resource=url, details={"error": str(exc)})
            raise

    def _sim_instant_query(self, promql: str) -> Dict[str, Any]:
        if not (promql or "").strip():
            raise ValidationError("PromQL expression must be non-empty.")
        with self.store.connect() as conn:
            sample = conn.execute("SELECT * FROM metric_samples ORDER BY rowid DESC LIMIT 1").fetchone()
        val = "0"
        if sample:
            ql = promql.lower()
            if "lease" in ql and "ttl" in ql:
                val = str(sample["min_vault_lease_ttl_seconds"])
            elif "lease" in ql:
                val = str(sample["active_vault_leases"])
            elif "memory" in ql:
                val = str(round(float(sample["node_memory_pct"]) / 100.0, 3))
            elif "duration" in ql or "latency" in ql:
                val = str(round(float(sample["p99_latency_ms"]) / 1000.0, 4))
            else:
                val = str(sample["http_requests_total"])
        return {"query": promql.strip(), "resultType": "vector", "result": [{"metric": {"source": "sqlite_sim"}, "value": [time.time(), val]}], "query_duration_ms": 0.5}

    def _sim_range_query(self, promql: str) -> Dict[str, Any]:
        if not (promql or "").strip():
            raise ValidationError("PromQL expression must be non-empty.")
        with self.store.connect() as conn:
            rows = conn.execute("SELECT * FROM metric_samples ORDER BY rowid DESC LIMIT 15").fetchall()
        rows = list(reversed(rows))
        values = [[idx, str(r["p99_latency_ms"])] for idx, r in enumerate(rows)]
        return {"query": promql.strip(), "resultType": "matrix", "result": [{"metric": {"source": "sqlite_sim"}, "values": values}], "query_duration_ms": 0.8}

    def _sim_targets_from_yaml(self) -> List[Dict[str, Any]]:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        prom_yml = os.path.join(repo_root, "monitoring", "prometheus", "prometheus.yml")
        if not os.path.exists(prom_yml):
            return []
        with open(prom_yml, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f) or {}
        out = []
        for sc in doc.get("scrape_configs", []):
            targets = [t for sc2 in sc.get("static_configs", []) for t in sc2.get("targets", [])]
            out.append({"job": sc.get("job_name"), "targets": targets, "health": "SIMULATED"})
        return out

    def _sim_rules_from_yaml(self) -> List[Dict[str, Any]]:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        rules_yml = os.path.join(repo_root, "monitoring", "prometheus", "alert_rules.yml")
        if not os.path.exists(rules_yml):
            return []
        with open(rules_yml, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f) or {}
        return list(doc.get("groups") or [])
