"""
Phase 2 Terraform Adapter supporting LIVE CLI execution and LOCAL_SIMULATED fallback.
Enforces strict plan-review-approval workflow, workspace isolation, 0600 plan protection,
and JobService locking without auto-applying or auto-retrying destructive runs.
"""

import hashlib
import json
import os
import time
import uuid
from typing import Any, Callable, Dict, List, Optional

from src.core.terraform_engine import TerraformEngine
from src.integrations.base import (
    AdapterCapability,
    AdapterHealthStatus,
    BaseIntegrationAdapter,
    HealthCheckResult,
    OperationRequest,
    OperationResult,
)
from src.integrations.terraform.executor import TerraformCLIExecutor
from src.integrations.terraform.models import sanitize_terraform_state_payload, validate_workspace_name
from src.services.job_service import JobService
from src.services.persistence import CloudForgeStore, scrub_secrets
from src.utils.errors import ExternalIntegrationError, NotFoundError, PreconditionError, ValidationError
from src.utils.provenance import utc_now_iso


class TerraformAdapter(BaseIntegrationAdapter):
    """Unified Terraform infrastructure adapter supporting live CLI and local simulation."""

    name = "terraform"

    def __init__(
        self,
        store: CloudForgeStore,
        job_service: JobService,
        mode_fn: Callable[[], str],
        tf_engine: Optional[TerraformEngine] = None,
        executor: Optional[TerraformCLIExecutor] = None,
    ):
        super().__init__(store=store, job_service=job_service, mode_fn=mode_fn)
        self.tf_engine = tf_engine or TerraformEngine()
        self.executor = executor or TerraformCLIExecutor(
            store=store,
            job_service=job_service,
            terraform_dir=self.tf_engine.terraform_dir,
        )

    def validate_configuration(self) -> Dict[str, Any]:
        tf_dir_exists = os.path.isdir(self.tf_engine.terraform_dir)
        tf_files = [f for f in os.listdir(self.tf_engine.terraform_dir) if f.endswith(".tf")] if tf_dir_exists else []
        tf_bin = self.executor.find_binary()
        mode = self.current_mode()
        valid = tf_dir_exists and len(tf_files) > 0 and (mode == "local_simulated" or tf_bin is not None)
        return {
            "integration": self.name,
            "mode": mode,
            "valid": valid,
            "terraform_dir": self.tf_engine.terraform_dir,
            "tf_files_count": len(tf_files),
            "binary_path": tf_bin,
        }

    def health_check(self) -> HealthCheckResult:
        t0 = time.perf_counter()
        mode = self.current_mode()
        if not os.path.isdir(self.tf_engine.terraform_dir):
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.MISCONFIGURED,
                mode=mode,
                detail=f"Terraform manifest directory missing: {self.tf_engine.terraform_dir}",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error_classification="MISCONFIGURED",
            )
        installed, ver, detail = self.executor.detect_version(timeout_seconds=2)
        latency = (time.perf_counter() - t0) * 1000.0
        if installed:
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.LIVE,
                mode=mode,
                detail=detail,
                version=ver,
                latency_ms=latency,
            )
        if mode == "local_simulated":
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.SIMULATED,
                mode=mode,
                detail="terraform binary not installed on host (local simulation active)",
                latency_ms=latency,
            )
        return HealthCheckResult(
            integration=self.name,
            status=AdapterHealthStatus.UNAVAILABLE,
            mode=mode,
            detail="terraform binary not installed on PATH",
            latency_ms=latency,
            error_classification="NOT_INSTALLED",
        )

    def get_capabilities(self) -> List[AdapterCapability]:
        return [
            AdapterCapability("version", "Detect Terraform binary version", "terraform:read", auto_retry_safe=True),
            AdapterCapability("validate", "Validate HCL syntax and module definitions", "terraform:read", auto_retry_safe=True),
            AdapterCapability("init", "Initialize Terraform backend and providers", "terraform:plan", mutating=True, uses_job_service=True),
            AdapterCapability("workspace_list", "List available Terraform workspaces", "terraform:read", auto_retry_safe=True),
            AdapterCapability("workspace_select", "Select or create isolated Terraform workspace", "terraform:plan", mutating=True),
            AdapterCapability("plan", "Generate execution plan artifact without applying", "terraform:plan", mutating=True, uses_job_service=True),
            AdapterCapability("show_plan", "Inspect sanitized execution plan summary", "terraform:read", auto_retry_safe=True),
            AdapterCapability(
                "apply",
                "Apply approved Terraform execution plan",
                "terraform:apply",
                mutating=True,
                requires_approval=True,
                supports_dry_run=True,
                uses_job_service=True,
                auto_retry_safe=False,
            ),
            AdapterCapability(
                "destroy",
                "Destroy managed Terraform infrastructure",
                "terraform:destroy",
                mutating=True,
                destructive=True,
                requires_approval=True,
                supports_dry_run=True,
                uses_job_service=True,
                auto_retry_safe=False,
            ),
            AdapterCapability("drift_detect", "Run refresh-only drift detection", "terraform:read", supports_dry_run=True, auto_retry_safe=True),
            AdapterCapability("state_show", "Inspect sanitized Terraform state metadata", "terraform:read", auto_retry_safe=True),
            AdapterCapability("logs", "Inspect Terraform operation execution logs", "terraform:read", auto_retry_safe=True),
        ]

    def execute_operation(self, req: OperationRequest) -> OperationResult:
        cap = self.get_capability(req.operation)
        self.enforce_authorization_and_approval(req, cap)
        env = validate_workspace_name(req.environment or "local")
        mode = self.current_mode()
        exec_mode = "LIVE" if mode == "live" else "SIMULATED"
        prov = "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED"
        t0 = time.perf_counter()

        try:
            if req.operation == "version":
                ok, ver, detail = self.executor.detect_version()
                res = OperationResult(
                    integration=self.name,
                    operation="version",
                    status="SUCCEEDED",
                    execution_mode="LIVE" if ok else "SIMULATED",
                    provenance="LIVE_MEASURED" if ok else "LOCAL_SIMULATED",
                    data={"installed": ok, "version": ver, "detail": detail},
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                )
            elif req.operation == "validate":
                res = self._op_validate(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "init":
                res = self._op_init(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "workspace_list":
                res = self._op_workspace_list(env, mode, exec_mode, prov, t0)
            elif req.operation == "workspace_select":
                res = self._op_workspace_select(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "plan":
                res = self._op_plan(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "show_plan":
                res = self._op_show_plan(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "apply":
                res = self._op_apply(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "destroy":
                res = self._op_destroy(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "drift_detect":
                res = self._op_drift(req, env, mode, exec_mode, prov, t0)
            elif req.operation == "state_show":
                res = self._op_state_show(env, mode, exec_mode, prov, t0)
            elif req.operation == "logs":
                res = self._op_logs(req, exec_mode, prov, t0)
            else:
                raise ValidationError(f"Unhandled Terraform operation '{req.operation}'.")

            self.record_operation_audit(req, cap, res, target_resource=env)
            return res
        except Exception as exc:
            err_res = OperationResult(
                integration=self.name,
                operation=req.operation,
                status="FAILED",
                execution_mode=exec_mode,
                provenance=prov,
                data={"error": str(exc)},
                error_classification=type(exc).__name__,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
            self.record_operation_audit(req, cap, err_res, target_resource=env, details={"error": str(exc)})
            raise

    def _op_validate(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        parsed = self.tf_engine.parse_manifests()
        logs = ""
        if mode == "live":
            cli = self.executor.run_cli(["validate", "-json"], workspace=env, timeout_seconds=min(req.timeout_seconds, 60))
            logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"terraform validate failed (exit {cli.returncode}): {cli.stderr or cli.stdout}")
            try:
                live_val = json.loads(cli.stdout)
                parsed["hcl_syntax_valid"] = bool(live_val.get("valid", True))
                parsed["diagnostics"] = [d.get("summary", "") for d in live_val.get("diagnostics", [])]
            except Exception:
                pass
        return OperationResult(
            integration=self.name,
            operation="validate",
            status="SUCCEEDED",
            execution_mode=exec_mode,
            provenance=prov,
            data=parsed,
            logs=logs,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _op_init(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        lock_key = f"tf:{env}"
        job_id = self.job_service.create_job(req.actor, "terraform_init", lock_key, snapshot={"environment": env})
        logs = ""
        try:
            if mode == "live":
                cli = self.executor.run_cli(["init", "-input=false", "-no-color"], workspace=env, job_id=job_id, timeout_seconds=req.timeout_seconds)
                logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
                if cli.returncode != 0:
                    raise ExternalIntegrationError(f"terraform init failed (exit {cli.returncode}): {cli.stderr or cli.stdout}")
            else:
                ws_dir = self.executor.workspace_data_dir(env)
                logs = f"Initialized local workspace directory {ws_dir} (simulated)"
            self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result={"environment": env})
            return OperationResult(
                integration=self.name,
                operation="init",
                status="SUCCEEDED",
                execution_mode=exec_mode,
                provenance=prov,
                data={"environment": env, "initialized": True},
                job_id=job_id,
                logs=logs,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _op_workspace_list(self, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if mode == "live":
            cli = self.executor.run_cli(["workspace", "list"], workspace=env, timeout_seconds=15)
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"terraform workspace list failed: {cli.stderr or cli.stdout}")
            workspaces = [line.lstrip("* ").strip() for line in cli.stdout.splitlines() if line.strip()]
            logs = cli.stdout
        else:
            workspaces = ["local", "staging", "production"]
            logs = ""
        return OperationResult(
            integration=self.name,
            operation="workspace_list",
            status="SUCCEEDED",
            execution_mode=exec_mode,
            provenance=prov,
            data={"workspaces": workspaces, "active_workspace": env},
            logs=logs,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _op_workspace_select(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        ws = validate_workspace_name(req.params.get("workspace") or env)
        logs = ""
        if mode == "live":
            cli = self.executor.run_cli(["workspace", "select", "-or-create", ws], workspace=ws, timeout_seconds=20)
            logs = cli.stdout + cli.stderr
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"terraform workspace select failed: {cli.stderr or cli.stdout}")
        else:
            self.executor.workspace_data_dir(ws)
        return OperationResult(
            integration=self.name,
            operation="workspace_select",
            status="SUCCEEDED",
            execution_mode=exec_mode,
            provenance=prov,
            data={"selected_workspace": ws},
            logs=logs,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _op_plan(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        node_count = int(req.params.get("node_count", 3))
        if not (1 <= node_count <= 30):
            raise ValidationError("node_count must be between 1 and 30.")
        self.executor.purge_expired_plans(ttl_seconds=900)
        lock_key = f"tf:{env}"
        job_id = self.job_service.create_job(req.actor, "terraform_plan", lock_key, snapshot={"environment": env, "node_count": node_count})

        try:
            with self.store.connect() as conn:
                st = conn.execute("SELECT * FROM terraform_state_metadata WHERE environment = ?", (env,)).fetchone()
            existing_res = json.loads(st["simulated_resources_json"]) if st and st["resource_count"] > 0 else []
            base_serial = int(st["serial"]) if st else 0

            plan_id = f"plan-{uuid.uuid4().hex[:12]}"
            plan_path = self.executor.secure_plan_path(plan_id)
            logs = ""

            if mode == "live":
                cli = self.executor.run_cli(
                    ["plan", "-input=false", "-no-color", f"-var=environment={env}", f"-var=worker_node_count={node_count}", f"-out={plan_path}"],
                    workspace=env,
                    job_id=job_id,
                    timeout_seconds=req.timeout_seconds,
                )
                logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
                if cli.returncode != 0:
                    raise ExternalIntegrationError(f"terraform plan failed (exit {cli.returncode}): {cli.stderr or cli.stdout}")
                try:
                    os.chmod(plan_path, 0o600)
                except OSError:
                    pass
                plan_sha = self.executor.sha256_file(plan_path)
                show_cli = self.executor.run_cli(["show", "-json", plan_path], workspace=env, timeout_seconds=30)
                planned_changes = []
                if show_cli.returncode == 0 and show_cli.stdout.strip():
                    try:
                        parsed_plan = json.loads(show_cli.stdout)
                        for rc in parsed_plan.get("resource_changes", []):
                            planned_changes.append({
                                "address": rc.get("address"),
                                "type": rc.get("type"),
                                "action": ",".join((rc.get("change") or {}).get("actions", ["no-op"])),
                            })
                    except Exception:
                        pass
                adds = sum(1 for c in planned_changes if "create" in c["action"])
                changes = sum(1 for c in planned_changes if "update" in c["action"])
                destroys = sum(1 for c in planned_changes if "delete" in c["action"])
                plan_data = {
                    "plan_id": plan_id,
                    "environment": env,
                    "base_serial": base_serial,
                    "total_resources_to_add": adds,
                    "total_resources_to_change": changes,
                    "total_resources_to_destroy": destroys,
                    "planned_resources": planned_changes,
                }
            else:
                plan_data = self.tf_engine.generate_plan(environment=env, node_count=node_count)
                plan_data["plan_id"] = plan_id
                plan_data["base_serial"] = base_serial
                adds = len(plan_data["planned_resources"]) if base_serial == 0 else (len(plan_data["planned_resources"]) if len(plan_data["planned_resources"]) > len(existing_res) else 0)
                changes = len(plan_data["planned_resources"]) if adds == 0 else 0
                plan_data["total_resources_to_add"] = adds
                plan_data["total_resources_to_change"] = changes
                plan_data["total_resources_to_destroy"] = 0
                payload_bytes = json.dumps(plan_data, sort_keys=True).encode("utf-8")
                fd = os.open(plan_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(payload_bytes)
                plan_sha = hashlib.sha256(payload_bytes).hexdigest()
                logs = f"Generated simulated plan {plan_id} for {env} (node_count={node_count})"

            now_iso = utc_now_iso()
            with self.store.connect(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO terraform_plans (
                        plan_id, state_id, environment, plan_file_path, plan_sha256, base_serial, node_count,
                        diff_summary_json, status, created_by, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PLANNED', ?, ?, ?)
                    """,
                    (
                        plan_id, st["id"] if st else None, env, plan_path, plan_sha, base_serial, node_count,
                        json.dumps(plan_data), req.actor.user_id, now_iso, time.time() + 900.0,
                    ),
                )
            self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result={"plan_id": plan_id})
            return OperationResult(
                integration=self.name,
                operation="plan",
                status="SUCCEEDED",
                execution_mode=exec_mode,
                provenance=prov,
                data={**plan_data, "plan_sha256": plan_sha, "requires_approval_before_apply": True},
                job_id=job_id,
                logs=logs,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _op_show_plan(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        plan_id = req.params.get("plan_id")
        if not plan_id:
            raise ValidationError("plan_id is required for show_plan.")
        with self.store.connect() as conn:
            prow = conn.execute("SELECT * FROM terraform_plans WHERE plan_id = ?", (plan_id,)).fetchone()
        if not prow:
            raise NotFoundError(f"Plan '{plan_id}' not found.")
        summary = json.loads(prow["diff_summary_json"])
        return OperationResult(
            integration=self.name,
            operation="show_plan",
            status="SUCCEEDED",
            execution_mode=exec_mode,
            provenance=prov,
            data={"plan_id": plan_id, "environment": prow["environment"], "status": prow["status"], "plan_sha256": prow["plan_sha256"], "summary": scrub_secrets(summary)},
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _op_apply(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        plan_id = req.params.get("plan_id")
        if not plan_id:
            raise ValidationError("plan_id is required for Terraform apply.")
        with self.store.connect() as conn:
            prow = conn.execute("SELECT * FROM terraform_plans WHERE plan_id = ?", (plan_id,)).fetchone()
            if not prow:
                raise NotFoundError(f"Terraform plan '{plan_id}' not found.")
            if prow["status"] not in {"PLANNED", "PENDING"}:
                raise PreconditionError(f"Plan '{plan_id}' is in status '{prow['status']}' and cannot be applied.")
            if float(prow["expires_at"]) < time.time():
                raise PreconditionError(f"Plan '{plan_id}' has expired (TTL 15m); generate a new plan.")
            target_env = prow["environment"]
            st_row = conn.execute("SELECT * FROM terraform_state_metadata WHERE environment = ?", (target_env,)).fetchone()
            current_serial = int(st_row["serial"]) if st_row else 0
            if current_serial != int(prow["base_serial"]):
                raise PreconditionError(f"Stale plan: state serial changed (#{prow['base_serial']} -> #{current_serial}).")

        if req.dry_run:
            return OperationResult(
                integration=self.name,
                operation="apply",
                status="SUCCEEDED",
                execution_mode=exec_mode,
                provenance="HYPOTHETICAL_ESTIMATE",
                data={"dry_run": True, "plan_id": plan_id, "environment": target_env},
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )

        plan_sha_actual = self.executor.sha256_file(prow["plan_file_path"])
        if plan_sha_actual != prow["plan_sha256"]:
            raise PreconditionError("Plan artifact SHA-256 verification failed; aborting apply.")

        lock_key = f"tf:{target_env}"
        job_id = self.job_service.create_job(
            req.actor,
            "terraform_apply",
            lock_key,
            idempotency_key=req.idempotency_key,
            snapshot={"environment": target_env, "plan_id": plan_id, "before_serial": current_serial},
        )
        before_ref = f"{target_env}:serial:{current_serial}"
        logs = ""
        try:
            if mode == "live":
                cli = self.executor.run_cli(
                    ["apply", "-input=false", "-no-color", "-auto-approve", prow["plan_file_path"]],
                    workspace=target_env,
                    job_id=job_id,
                    timeout_seconds=req.timeout_seconds,
                )
                logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
                if cli.returncode != 0:
                    raise ExternalIntegrationError(f"terraform apply failed (exit {cli.returncode}): {cli.stderr or cli.stdout}")
                state_cli = self.executor.run_cli(["show", "-json"], workspace=target_env, timeout_seconds=30)
                parsed_state = sanitize_terraform_state_payload(json.loads(state_cli.stdout) if state_cli.returncode == 0 and state_cli.stdout.strip() else {})
                resources_list = []
                root_mod = (parsed_state.get("values") or {}).get("root_module") or {}
                for r in root_mod.get("resources", []):
                    resources_list.append({"address": r.get("address"), "type": r.get("type")})
                sanitized_outputs = scrub_secrets((parsed_state.get("values") or {}).get("outputs") or {})
                new_serial = current_serial + 1
                lineage = (st_row["lineage"] if st_row else None) or str(uuid.uuid4())
                apply_dur = cli.duration_seconds
            else:
                tf_res = self.tf_engine.apply_infrastructure(environment=target_env, node_count=int(prow["node_count"]))
                resources_list = tf_res["applied_resources"]
                sanitized_outputs = {
                    "cluster_endpoint": tf_res["cluster_endpoint"],
                    "vault_active_address": tf_res["vault_active_address"],
                }
                new_serial = current_serial + 1
                lineage = (st_row["lineage"] if st_row else None) or str(uuid.uuid4())
                apply_dur = tf_res["apply_duration_seconds"]
                logs = f"Applied simulated plan {plan_id} -> {len(resources_list)} resources (Serial #{new_serial})"

            state_sha = hashlib.sha256(json.dumps(resources_list, sort_keys=True).encode("utf-8")).hexdigest()[:16]
            state_id = st_row["id"] if st_row else str(uuid.uuid4())
            now_iso = utc_now_iso()
            with self.store.connect(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO terraform_state_metadata (
                        id, environment, backend_type, serial, lineage, state_sha256,
                        resource_count, sanitized_outputs_json, simulated_resources_json, needs_reconciliation, provenance, last_synced_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                    ON CONFLICT(environment) DO UPDATE SET
                        serial = excluded.serial, state_sha256 = excluded.state_sha256,
                        resource_count = excluded.resource_count, sanitized_outputs_json = excluded.sanitized_outputs_json,
                        simulated_resources_json = excluded.simulated_resources_json,
                        needs_reconciliation = 0, provenance = excluded.provenance, last_synced_at = excluded.last_synced_at
                    """,
                    (
                        state_id, target_env,
                        "remote" if mode == "live" else "local",
                        new_serial, lineage, state_sha, len(resources_list),
                        json.dumps(sanitized_outputs), json.dumps(resources_list), prov, now_iso,
                    ),
                )
                conn.execute("UPDATE terraform_plans SET status = 'APPLIED' WHERE plan_id = ?", (plan_id,))
                conn.execute(
                    """
                    INSERT INTO terraform_executions (
                        id, deployment_id, state_id, plan_id, environment, action, status, duration_seconds,
                        provenance, summary_json, initiated_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'APPLY', 'SUCCEEDED', ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()), req.params.get("deployment_id"), state_id, plan_id, target_env, apply_dur,
                        prov, json.dumps({"resources": len(resources_list), "serial": new_serial}),
                        req.actor.user_id, now_iso,
                    ),
                )

            self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result={"serial": new_serial, "resource_count": len(resources_list)})
            return OperationResult(
                integration=self.name,
                operation="apply",
                status="SUCCEEDED",
                execution_mode=exec_mode,
                provenance=prov,
                data={"plan_id": plan_id, "environment": target_env, "serial": new_serial, "resources_applied_count": len(resources_list), "apply_duration_seconds": apply_dur, "sanitized_outputs": sanitized_outputs},
                job_id=job_id,
                logs=logs,
                before_ref=before_ref,
                after_ref=f"{target_env}:serial:{new_serial}",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _op_destroy(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if req.params.get("confirm_env_text") != env:
            raise ValidationError(f"Confirmation failed: type exact environment name '{env}' before destroying.")
        if req.dry_run:
            return OperationResult(
                integration=self.name,
                operation="destroy",
                status="SUCCEEDED",
                execution_mode=exec_mode,
                provenance="HYPOTHETICAL_ESTIMATE",
                data={"dry_run": True, "environment": env},
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )

        lock_key = f"tf:{env}"
        job_id = self.job_service.create_job(req.actor, "terraform_destroy", lock_key, snapshot={"environment": env})
        logs = ""
        try:
            with self.store.connect() as conn:
                st = conn.execute("SELECT * FROM terraform_state_metadata WHERE environment = ?", (env,)).fetchone()
            old_serial = int(st["serial"]) if st else 0
            if mode == "live":
                cli = self.executor.run_cli(
                    ["destroy", "-input=false", "-no-color", "-auto-approve", f"-var=environment={env}"],
                    workspace=env,
                    job_id=job_id,
                    timeout_seconds=req.timeout_seconds,
                )
                logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
                if cli.returncode != 0:
                    raise ExternalIntegrationError(f"terraform destroy failed: {cli.stderr or cli.stdout}")
            else:
                logs = f"Destroyed simulated resources in environment '{env}' (Serial #{old_serial + 1})"

            with self.store.connect(immediate=True) as conn:
                if st:
                    conn.execute(
                        "UPDATE terraform_state_metadata SET serial = serial + 1, resource_count = 0, sanitized_outputs_json = '{}', simulated_resources_json = '[]', last_synced_at = ? WHERE environment = ?",
                        (utc_now_iso(), env),
                    )
                    conn.execute(
                        "INSERT INTO terraform_executions (id, state_id, environment, action, status, duration_seconds, provenance, summary_json, initiated_by, created_at) VALUES (?, ?, ?, 'DESTROY', 'SUCCEEDED', 0.2, ?, ?, ?, ?)",
                        (str(uuid.uuid4()), st["id"], env, prov, json.dumps({"destroyed_from_serial": old_serial}), req.actor.user_id, utc_now_iso()),
                    )
                conn.execute("DELETE FROM kubernetes_clusters WHERE environment = ?", (env,))
            self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result={"destroyed_environment": env})
            return OperationResult(
                integration=self.name,
                operation="destroy",
                status="SUCCEEDED",
                execution_mode=exec_mode,
                provenance=prov,
                data={"environment": env, "destroyed": True},
                job_id=job_id,
                logs=logs,
                before_ref=f"{env}:serial:{old_serial}",
                after_ref=f"{env}:serial:{old_serial + 1}",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _op_drift(self, req: OperationRequest, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        logs = ""
        if mode == "live":
            cli = self.executor.run_cli(
                ["plan", "-refresh-only", "-detailed-exitcode", "-input=false", "-no-color", f"-var=environment={env}"],
                workspace=env,
                timeout_seconds=min(req.timeout_seconds, 120),
            )
            logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
            if cli.returncode == 0:
                drifted = False
            elif cli.returncode == 2:
                drifted = True
            else:
                raise ExternalIntegrationError(f"terraform refresh-only drift check failed: {cli.stderr or cli.stdout}")
            data = {"environment": env, "drift_detected": drifted, "exit_code": cli.returncode}
        else:
            with self.store.connect() as conn:
                st = conn.execute("SELECT needs_reconciliation FROM terraform_state_metadata WHERE environment = ?", (env,)).fetchone()
            drifted = bool(st and st["needs_reconciliation"])
            data = {"environment": env, "drift_detected": drifted}
        return OperationResult(
            integration=self.name,
            operation="drift_detect",
            status="SUCCEEDED",
            execution_mode=exec_mode,
            provenance=prov,
            data=data,
            logs=logs,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _op_state_show(self, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        logs = ""
        if mode == "live":
            cli = self.executor.run_cli(["show", "-json"], workspace=env, timeout_seconds=30)
            logs = cli.stderr or ""
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"terraform show failed: {cli.stderr or cli.stdout}")
            state_doc = sanitize_terraform_state_payload(json.loads(cli.stdout) if cli.stdout.strip() else {})
            data = {"environment": env, "state": state_doc}
        else:
            with self.store.connect() as conn:
                st = conn.execute("SELECT * FROM terraform_state_metadata WHERE environment = ?", (env,)).fetchone()
            data = {
                "environment": env,
                "serial": st["serial"] if st else 0,
                "resource_count": st["resource_count"] if st else 0,
                "sanitized_outputs": json.loads(st["sanitized_outputs_json"]) if st else {},
                "resources": json.loads(st["simulated_resources_json"]) if st else [],
            }
        return OperationResult(
            integration=self.name,
            operation="state_show",
            status="SUCCEEDED",
            execution_mode=exec_mode,
            provenance=prov,
            data=data,
            logs=logs,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _op_logs(self, req: OperationRequest, exec_mode: str, prov: str, t0: float) -> OperationResult:
        job_id = req.params.get("job_id")
        if job_id:
            job = self.job_service.get_job(job_id)
            return OperationResult(
                integration=self.name,
                operation="logs",
                status="SUCCEEDED",
                execution_mode=exec_mode,
                provenance=prov,
                data={"job": scrub_secrets(job)},
                job_id=job_id,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
        with self.store.connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, job_type, status, error_message, created_at, finished_at FROM background_jobs WHERE job_type LIKE 'terraform_%' ORDER BY created_at DESC LIMIT 25"
                ).fetchall()
            ]
        return OperationResult(
            integration=self.name,
            operation="logs",
            status="SUCCEEDED",
            execution_mode=exec_mode,
            provenance=prov,
            data={"recent_jobs": rows},
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )
