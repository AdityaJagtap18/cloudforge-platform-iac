"""
Common Integration Adapter Contract & Typed Models for CloudForge-IaC Phase 2.
Every adapter separates LIVE vs SIMULATED vs UNAVAILABLE vs MISCONFIGURED
explicitly and enforces RBAC, approval validation, and hash-chained auditing.
"""

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from enum import Enum
import time
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional

from src.utils.errors import AuthorizationError, NotFoundError, ValidationError
from src.utils.provenance import utc_now_iso

if TYPE_CHECKING:
    from src.services.auth_service import ActorContext
    from src.services.job_service import JobService
    from src.services.persistence import CloudForgeStore


class AdapterHealthStatus(str, Enum):
    LIVE = "LIVE"
    SIMULATED = "SIMULATED"
    UNAVAILABLE = "UNAVAILABLE"
    MISCONFIGURED = "MISCONFIGURED"


@dataclass(frozen=True)
class HealthCheckResult:
    integration: str
    status: AdapterHealthStatus
    mode: str  # "live" | "local_simulated"
    detail: str
    version: Optional[str] = None
    checked_at: str = field(default_factory=utc_now_iso)
    latency_ms: float = 0.0
    error_classification: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        compat_status = (
            "CONNECTED"
            if self.status == AdapterHealthStatus.LIVE
            else ("LOCAL_SIMULATED" if self.status == AdapterHealthStatus.SIMULATED else "UNAVAILABLE")
        )
        phase1_state = (
            "AVAILABLE"
            if self.status == AdapterHealthStatus.LIVE
            else (
                "NOT_INSTALLED"
                if self.error_classification == "NOT_INSTALLED"
                else self.status.value
            )
        )
        return {
            "integration": self.integration,
            "mode": self.mode,
            "status": compat_status,
            "adapter_status": self.status.value,
            "health_state": phase1_state,
            "detail": self.detail,
            "version": self.version,
            "checked_at": self.checked_at,
            "latency_ms": round(self.latency_ms, 2),
            "error_classification": self.error_classification,
            **self.extra,
        }


@dataclass(frozen=True)
class AdapterCapability:
    operation: str
    description: str
    required_permission: str
    mutating: bool = False
    destructive: bool = False
    requires_approval: bool = False
    supports_dry_run: bool = False
    uses_job_service: bool = False
    auto_retry_safe: bool = False
    supports_live: bool = True
    supports_simulated: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class OperationRequest:
    operation: str
    actor: Optional["ActorContext"] = None
    environment: str = "local"
    params: Dict[str, Any] = field(default_factory=dict)
    confirm: bool = False
    dry_run: bool = False
    approval_ref: Optional[str] = None
    idempotency_key: Optional[str] = None
    timeout_seconds: int = 300


@dataclass
class OperationResult:
    integration: str
    operation: str
    status: str  # SUCCEEDED | FAILED | PENDING | CANCELLED
    execution_mode: str  # LIVE | SIMULATED
    provenance: str  # LIVE_MEASURED | LOCAL_SIMULATED | HYPOTHETICAL_ESTIMATE
    data: Dict[str, Any] = field(default_factory=dict)
    job_id: Optional[str] = None
    logs: str = ""
    duration_ms: float = 0.0
    error_classification: Optional[str] = None
    before_ref: Optional[str] = None
    after_ref: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class BaseIntegrationAdapter(ABC):
    """Abstract base class defining the common Phase 2 infrastructure adapter contract."""

    name: str = "base"

    def __init__(
        self,
        store: "CloudForgeStore",
        job_service: "JobService",
        mode_fn: Callable[[], str],
    ):
        self.store = store
        self.job_service = job_service
        self.mode_fn = mode_fn

    def current_mode(self) -> str:
        mode = (self.mode_fn() or "local_simulated").strip().lower()
        return "live" if mode == "live" else "local_simulated"

    @abstractmethod
    def validate_configuration(self) -> Dict[str, Any]:
        """Validate adapter-specific executables, paths, endpoints, and credentials without mutating state."""

    @abstractmethod
    def health_check(self) -> HealthCheckResult:
        """Probe live connectivity/tooling without fabricating LIVE status when unavailable."""

    @abstractmethod
    def get_capabilities(self) -> List[AdapterCapability]:
        """Declare supported operations, RBAC permissions, approval & JobService policies."""

    def get_capability(self, operation: str) -> AdapterCapability:
        for cap in self.get_capabilities():
            if cap.operation == operation:
                return cap
        raise ValidationError(f"Unsupported operation '{operation}' for integration '{self.name}'.")

    def enforce_authorization_and_approval(self, req: OperationRequest, cap: AdapterCapability) -> None:
        if req.actor is None:
            raise AuthorizationError(f"Authenticated ActorContext required for '{self.name}.{req.operation}'.")
        if cap.required_permission not in req.actor.permissions:
            self.store.record_audit_event(
                req.actor.user_id,
                req.actor.username,
                req.actor.role_name,
                self.name,
                f"{self.name.upper()}_{cap.operation.upper()}_DENIED",
                "DENIED",
                "LIVE_MEASURED" if self.current_mode() == "live" else "LOCAL_SIMULATED",
                details={"required_permission": cap.required_permission},
            )
            raise AuthorizationError(
                f"Role '{req.actor.role_name}' lacks permission '{cap.required_permission}' for '{self.name}.{cap.operation}'."
            )
        if cap.requires_approval and not req.confirm:
            raise ValidationError(
                f"Operation '{self.name}.{req.operation}' requires explicit operator approval (confirm=True)."
            )

    def record_operation_audit(
        self,
        req: OperationRequest,
        cap: AdapterCapability,
        result: OperationResult,
        target_resource: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        if req.actor is None:
            return
        payload = {
            "integration": self.name,
            "operation": req.operation,
            "environment": req.environment,
            "execution_mode": result.execution_mode,
            "job_id": result.job_id,
            "approval_ref": req.approval_ref,
            "error_classification": result.error_classification,
            "before_ref": result.before_ref,
            "after_ref": result.after_ref,
        }
        if details:
            payload.update(details)
        from src.services.persistence import scrub_secrets

        outcome = "SUCCESS" if result.status in {"SUCCEEDED", "PENDING"} else "FAILED"
        self.store.record_audit_event(
            req.actor.user_id,
            req.actor.username,
            req.actor.role_name,
            self.name,
            f"{self.name.upper()}_{cap.operation.upper()}",
            outcome,
            result.provenance,
            resource_id=target_resource,
            details=scrub_secrets(payload),
        )

    @abstractmethod
    def execute_operation(self, req: OperationRequest) -> OperationResult:
        """Execute a typed operation cleanly respecting LIVE vs SIMULATED boundaries."""

    def get_operation_status(self, job_id: str) -> Dict[str, Any]:
        """Inspect JobService execution status for an operation job ID."""
        job = self.job_service.get_job(job_id)
        if not job:
            raise NotFoundError(f"Operation job '{job_id}' not found.")
        return {
            "integration": self.name,
            "job_id": job["id"],
            "job_type": job["job_type"],
            "status": job["status"],
            "progress_pct": job["progress_pct"],
            "error_message": job["error_message"],
            "created_at": job["created_at"],
            "finished_at": job["finished_at"],
        }
