"""
Unified Integration Registry for CloudForge-IaC Phase 2.
Coordinates adapter lookup, live vs simulated health aggregation, capability discovery,
and guarded operation dispatch with zero UI-side adapter hardcoding.
"""

import logging
import threading
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from src.integrations.base import (
    AdapterCapability,
    AdapterHealthStatus,
    BaseIntegrationAdapter,
    HealthCheckResult,
    OperationRequest,
    OperationResult,
)
from src.utils.errors import NotFoundError, ValidationError

if TYPE_CHECKING:
    from src.services.persistence import CloudForgeStore


logger = logging.getLogger("cloudforge.registry")


class IntegrationRegistry:
    """Central registry of all Phase 2 infrastructure integration adapters."""

    def __init__(self, store: "CloudForgeStore"):
        self.store = store
        self._adapters: Dict[str, BaseIntegrationAdapter] = {}
        self._lock = threading.Lock()
        self._last_health: Dict[str, HealthCheckResult] = {}

    def register(self, adapter: BaseIntegrationAdapter) -> None:
        key = adapter.name.strip().lower()
        with self._lock:
            self._adapters[key] = adapter

    def get(self, name: str) -> BaseIntegrationAdapter:
        key = (name or "").strip().lower()
        with self._lock:
            adapter = self._adapters.get(key)
        if adapter is None:
            raise NotFoundError(f"Integration adapter '{name}' is not registered.")
        return adapter

    def list_names(self) -> List[str]:
        with self._lock:
            return list(self._adapters.keys())

    def validate_all(self) -> Dict[str, Dict[str, Any]]:
        results: Dict[str, Dict[str, Any]] = {}
        for name in self.list_names():
            adapter = self.get(name)
            try:
                results[name] = adapter.validate_configuration()
            except Exception as exc:
                results[name] = {"valid": False, "error": str(exc)}
        return results

    def health_report(self) -> Dict[str, Any]:
        """Run health_check() across all registered adapters and update integration_health_cache."""
        probes: Dict[str, Dict[str, Any]] = {}
        results_obj: Dict[str, HealthCheckResult] = {}
        for name in self.list_names():
            adapter = self.get(name)
            try:
                res = adapter.health_check()
            except Exception as exc:
                res = HealthCheckResult(
                    integration=name,
                    status=AdapterHealthStatus.UNAVAILABLE,
                    mode=adapter.current_mode(),
                    detail=f"Health check raised {type(exc).__name__}: {str(exc)[:120]}",
                    error_classification="HEALTH_CHECK_ERROR",
                )
            results_obj[name] = res
            probes[name] = res.to_dict()

        with self._lock:
            self._last_health = results_obj

        try:
            with self.store.connect(immediate=True) as conn:
                for name, p in probes.items():
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO integration_health_cache
                        (name, mode, status, health_state, detail, checked_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (name, p["mode"], p["status"], p["health_state"], p["detail"], p["checked_at"]),
                    )
        except Exception as exc:
            logger.warning("Failed to cache integration health report: %s", type(exc).__name__)

        return {
            "probes": probes,
            "live_count": sum(1 for r in results_obj.values() if r.status == AdapterHealthStatus.LIVE),
            "simulated_count": sum(1 for r in results_obj.values() if r.status == AdapterHealthStatus.SIMULATED),
            "unavailable_count": sum(1 for r in results_obj.values() if r.status == AdapterHealthStatus.UNAVAILABLE),
            "misconfigured_count": sum(1 for r in results_obj.values() if r.status == AdapterHealthStatus.MISCONFIGURED),
            "total_adapters": len(probes),
        }

    def capabilities_report(self, name: Optional[str] = None) -> Dict[str, List[Dict[str, Any]]]:
        names = [name.strip().lower()] if name else self.list_names()
        out: Dict[str, List[Dict[str, Any]]] = {}
        for n in names:
            adapter = self.get(n)
            out[n] = [c.to_dict() for c in adapter.get_capabilities()]
        return out

    def execute(self, integration: str, req: OperationRequest) -> OperationResult:
        adapter = self.get(integration)
        cap = adapter.get_capability(req.operation)
        mode = adapter.current_mode()
        if mode == "live" and not cap.supports_live:
            raise ValidationError(f"Operation '{integration}.{req.operation}' is not supported in live mode.")
        if mode == "local_simulated" and not cap.supports_simulated:
            raise ValidationError(f"Operation '{integration}.{req.operation}' is not supported in simulated mode.")
        return adapter.execute_operation(req)

    def get_operation_status(self, integration: str, job_id: str) -> Dict[str, Any]:
        return self.get(integration).get_operation_status(job_id)
