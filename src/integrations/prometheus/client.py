"""Official HTTP API client for Prometheus (/api/v1/* and /-/healthy)."""

import time
from typing import Any, Dict, List, Optional

import requests

from src.integrations.prometheus.models import PrometheusQueryResult
from src.utils.errors import ExternalIntegrationError, ValidationError


class PrometheusHTTPClient:
    """Thin HTTP client for Prometheus v1 query, target, rule, and alert endpoints."""

    def __init__(self, timeout_s: float = 2.0):
        self.timeout_s = float(timeout_s)

    def _get(self, base_url: str, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{base_url.rstrip('/')}{path}"
        try:
            resp = requests.get(url, params=params, timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Prometheus request to {path} failed: {type(exc).__name__}: {exc}") from exc
        if resp.status_code != 200:
            raise ExternalIntegrationError(f"Prometheus {path} returned HTTP {resp.status_code}: {resp.text[:160]}")
        try:
            payload = resp.json()
        except Exception as exc:
            raise ExternalIntegrationError(f"Prometheus {path} returned non-JSON response.") from exc
        if payload.get("status") != "success":
            err = payload.get("error") or payload.get("errorType") or "query error"
            raise ExternalIntegrationError(f"Prometheus API error on {path}: {err}")
        return payload

    def check_health(self, base_url: str) -> float:
        t0 = time.perf_counter()
        url = f"{base_url.rstrip('/')}/-/healthy"
        try:
            resp = requests.get(url, timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise ExternalIntegrationError(f"Prometheus health check failed: {type(exc).__name__}: {exc}") from exc
        if resp.status_code != 200:
            raise ExternalIntegrationError(f"Prometheus /-/healthy returned HTTP {resp.status_code}")
        return (time.perf_counter() - t0) * 1000.0

    def instant_query(self, base_url: str, promql: str, eval_time: Optional[str] = None) -> PrometheusQueryResult:
        if not (promql or "").strip():
            raise ValidationError("PromQL expression must be non-empty.")
        t0 = time.perf_counter()
        params: Dict[str, Any] = {"query": promql.strip()}
        if eval_time:
            params["time"] = eval_time
        payload = self._get(base_url, "/api/v1/query", params=params)
        data = payload.get("data") or {}
        return PrometheusQueryResult(
            promql=promql.strip(),
            result_type=data.get("resultType", "vector"),
            result=list(data.get("result") or []),
            query_duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    def range_query(
        self,
        base_url: str,
        promql: str,
        start: str,
        end: str,
        step: str = "30s",
    ) -> PrometheusQueryResult:
        if not (promql or "").strip():
            raise ValidationError("PromQL expression must be non-empty.")
        t0 = time.perf_counter()
        params = {"query": promql.strip(), "start": start, "end": end, "step": step}
        payload = self._get(base_url, "/api/v1/query_range", params=params)
        data = payload.get("data") or {}
        return PrometheusQueryResult(
            promql=promql.strip(),
            result_type=data.get("resultType", "matrix"),
            result=list(data.get("result") or []),
            query_duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    def list_targets(self, base_url: str) -> Dict[str, Any]:
        payload = self._get(base_url, "/api/v1/targets")
        data = payload.get("data") or {}
        return {
            "activeTargets": list(data.get("activeTargets") or []),
            "droppedTargets": list(data.get("droppedTargets") or []),
        }

    def list_rules(self, base_url: str) -> List[Dict[str, Any]]:
        payload = self._get(base_url, "/api/v1/rules")
        return list((payload.get("data") or {}).get("groups") or [])

    def list_alerts(self, base_url: str) -> List[Dict[str, Any]]:
        payload = self._get(base_url, "/api/v1/alerts")
        return list((payload.get("data") or {}).get("alerts") or [])
