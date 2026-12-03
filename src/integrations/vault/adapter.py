"""
Phase 2 HashiCorp Vault Adapter supporting real hvac operations & local AES-GCM simulation.
Strictly prevents secret values from ever appearing in logs, audit events, or error strings.
"""

import json
import os
import time
from typing import Any, Callable, Dict, List, Optional

from src.integrations.base import (
    AdapterCapability,
    AdapterHealthStatus,
    BaseIntegrationAdapter,
    HealthCheckResult,
    OperationRequest,
    OperationResult,
)
from src.integrations.vault.executor import VaultHvacExecutor
from src.integrations.vault.models import validate_kv_path
from src.services.job_service import JobService
from src.services.persistence import CloudForgeStore
from src.utils.config import CloudForgeSettings
from src.utils.errors import ExternalIntegrationError, ValidationError
from src.utils.vault_client import resolve_vault_auth_method


class VaultAdapter(BaseIntegrationAdapter):
    """Unified HashiCorp Vault adapter across Token/Kubernetes/AppRole/TokenFile auth."""

    name = "vault"

    def __init__(
        self,
        store: CloudForgeStore,
        job_service: JobService,
        mode_fn: Callable[[], str],
        vault_addr_fn: Callable[[], str],
        settings: Optional[CloudForgeSettings] = None,
        executor: Optional[VaultHvacExecutor] = None,
    ):
        super().__init__(store=store, job_service=job_service, mode_fn=mode_fn)
        self.vault_addr_fn = vault_addr_fn
        self.settings = settings
        self.executor = executor or VaultHvacExecutor(settings=settings)
        # In-memory KV-v2 store ONLY for local_simulated mode (never persisted as plaintext password table)
        self._sim_kv_store: Dict[str, Dict[str, Any]] = {
            "database/credentials": {"metadata": {"version": 1}, "note": "local_simulated_placeholder"}
        }

    def validate_configuration(self) -> Dict[str, Any]:
        addr = (self.vault_addr_fn() or "").strip()
        mode = self.current_mode()
        valid_url = addr.startswith(("http://", "https://"))
        return {
            "integration": self.name,
            "mode": mode,
            "vault_addr": addr,
            "auth_method": resolve_vault_auth_method(self.settings),
            "valid": valid_url,
        }

    def health_check(self) -> HealthCheckResult:
        t0 = time.perf_counter()
        mode = self.current_mode()
        addr = (self.vault_addr_fn() or "").strip()
        if not addr.startswith(("http://", "https://")):
            return HealthCheckResult(
                self.name, AdapterHealthStatus.MISCONFIGURED, mode, f"Invalid Vault URL scheme: {addr}", latency_ms=(time.perf_counter() - t0) * 1000.0, error_classification="MISCONFIGURED"
            )
        try:
            h = self.executor.read_health(addr)
            latency = (time.perf_counter() - t0) * 1000.0
            if not h["sealed"] and h["initialized"] and h["status_code"] in (200, 429, 472, 473):
                return HealthCheckResult(
                    self.name, AdapterHealthStatus.LIVE, mode, f"{addr} unsealed/ready via hvac (HTTP {h['status_code']})", version=h.get("version"), latency_ms=latency
                )
            detail = f"{addr} sealed or uninitialized (HTTP {h['status_code']})"
            return HealthCheckResult(
                self.name,
                AdapterHealthStatus.SIMULATED if mode == "local_simulated" else AdapterHealthStatus.UNAVAILABLE,
                mode,
                detail,
                latency_ms=latency,
                error_classification="VAULT_SEALED_OR_UNINIT",
            )
        except Exception as exc:
            latency = (time.perf_counter() - t0) * 1000.0
            if mode == "local_simulated":
                return HealthCheckResult(self.name, AdapterHealthStatus.SIMULATED, mode, f"{addr} unreachable (local simulation active): {type(exc).__name__}", latency_ms=latency)
            return HealthCheckResult(self.name, AdapterHealthStatus.UNAVAILABLE, mode, f"{addr} unreachable ({type(exc).__name__})", latency_ms=latency, error_classification=type(exc).__name__)

    def get_capabilities(self) -> List[AdapterCapability]:
        return [
            AdapterCapability("health", "Inspect Vault seal, init, and HA health status", "vault:status", auto_retry_safe=True),
            AdapterCapability("auth_status", "Inspect active token/auth method metadata & TTL (redacted)", "vault:status", auto_retry_safe=True),
            AdapterCapability("list_engines", "List mounted secrets engines", "vault:status", auto_retry_safe=True),
            AdapterCapability("kv_read", "Read KV-v2 secret version (audit excludes payload)", "vault:lease:issue_privileged", auto_retry_safe=True),
            AdapterCapability("kv_write", "Write KV-v2 secret version (audit excludes payload)", "vault:policy:write", mutating=True),
            AdapterCapability("lease_lookup", "Lookup dynamic lease TTL and metadata", "vault:lease:read_all", auto_retry_safe=True),
            AdapterCapability("lease_renew", "Renew active Vault lease TTL", "vault:lease:issue_basic", mutating=True),
            AdapterCapability("lease_revoke", "Revoke Vault lease immediately or queue REVOCATION_PENDING", "vault:lease:revoke_any", mutating=True, requires_approval=True),
            AdapterCapability("transit_health", "Inspect Vault Transit engine status", "vault:status", auto_retry_safe=True),
        ]

    def execute_operation(self, req: OperationRequest) -> OperationResult:
        cap = self.get_capability(req.operation)
        self.enforce_authorization_and_approval(req, cap)
        mode = self.current_mode()
        exec_mode = "LIVE" if mode == "live" else "SIMULATED"
        prov = "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED"
        addr = (self.vault_addr_fn() or "").strip()
        t0 = time.perf_counter()

        try:
            op = req.operation
            audit_target = None
            if op == "health":
                hc = self.health_check()
                data = hc.to_dict()
            elif op == "auth_status":
                if mode == "live":
                    data = self.executor.lookup_self_token(addr)
                else:
                    data = {"auth_method": resolve_vault_auth_method(self.settings), "policies": ["root-local-sim"], "ttl": 3600, "renewable": True}
            elif op == "list_engines":
                if mode == "live":
                    mounts = self.executor.list_secrets_engines(addr)
                else:
                    mounts = ["secret (kv-v2)", "transit (aes256-gcm96)", "database (local_sim)"]
                data = {"mounts": mounts}
            elif op == "kv_read":
                mount = req.params.get("mount_point", "secret")
                path = validate_kv_path(req.params.get("path", ""))
                audit_target = f"{mount}/{path}"
                data = self.executor.kv_v2_read(addr, mount, path) if mode == "live" else {"mount_point": mount, "path": path, "secret_data": dict(self._sim_kv_store.get(path, {})), "metadata": {"version": 1}}
            elif op == "kv_write":
                mount = req.params.get("mount_point", "secret")
                path = validate_kv_path(req.params.get("path", ""))
                secret_dict = req.params.get("secret_data")
                if not isinstance(secret_dict, dict) or not secret_dict:
                    raise ValidationError("secret_data must be a non-empty dictionary.")
                audit_target = f"{mount}/{path}"
                if mode == "live":
                    data = self.executor.kv_v2_write(addr, mount, path, secret_dict)
                else:
                    self._sim_kv_store[path] = dict(secret_dict)
                    data = {"mount_point": mount, "path": path, "version": 1, "written_keys_count": len(secret_dict)}
            elif op == "lease_lookup":
                lid = req.params.get("lease_id", "")
                audit_target = lid
                if mode == "live":
                    data = self.executor.lookup_lease(addr, lid)
                else:
                    with self.store.connect() as conn:
                        row = conn.execute("SELECT lease_id, role_name, db_username, ttl_seconds, max_ttl_seconds, status, expires_at FROM vault_leases WHERE lease_id = ?", (lid,)).fetchone()
                    if not row:
                        raise ValidationError(f"Lease '{lid}' not found.")
                    data = dict(row)
            elif op == "lease_renew":
                lid = req.params.get("lease_id", "")
                inc = int(req.params.get("increment_seconds", 300))
                audit_target = lid
                data = self.executor.renew_lease(addr, lid, inc) if mode == "live" else {"lease_id": lid, "renewed": True, "increment": inc}
            elif op == "lease_revoke":
                lid = req.params.get("lease_id", "")
                audit_target = lid
                if mode == "live":
                    self.executor.revoke_lease(addr, lid)
                data = {"lease_id": lid, "status": "REVOKED"}
            elif op == "transit_health":
                kname = req.params.get("key_name", "platform-data-key")
                audit_target = kname
                if mode == "live":
                    data = self.executor.transit_status(addr, kname)
                else:
                    with self.store.connect() as conn:
                        row = conn.execute("SELECT MAX(version) AS v, MAX(kek_version) AS kv FROM vault_transit_keys").fetchone()
                    data = {"name": kname, "type": "aes256-gcm96", "latest_version": int(row["v"] or 1), "kek_version": int(row["kv"] or 1)}
            else:
                raise ValidationError(f"Unhandled Vault operation '{op}'.")

            res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            # CRITICAL: pass sanitized summary only (never raw secret_data!) into audit event
            audit_details = {"vault_operation": op}
            if op == "kv_write":
                audit_details["written_keys_count"] = data.get("written_keys_count") or len(req.params.get("secret_data") or {})
            elif op == "kv_read":
                audit_details["redacted"] = True
            self.record_operation_audit(req, cap, res, target_resource=audit_target, details=audit_details)
            return res
        except Exception as exc:
            err_res = OperationResult(self.name, req.operation, "FAILED", exec_mode, prov, {"error": str(exc)}, error_classification=type(exc).__name__, duration_ms=(time.perf_counter() - t0) * 1000.0)
            self.record_operation_audit(req, cap, err_res, target_resource=req.params.get("path") or req.params.get("lease_id"), details={"error": str(exc)})
            raise
