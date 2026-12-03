"""
Phase 2 Helm Adapter supporting real Helm CLI execution (with context/namespace safety)
and local chart YAML rendering/revision tracking.
"""

import json
import os
import re
import time
import uuid
from typing import Any, Callable, Dict, List, Optional
import yaml

from src.core.k8s_helm_manager import KubernetesHelmManager
from src.integrations.base import (
    AdapterCapability,
    AdapterHealthStatus,
    BaseIntegrationAdapter,
    HealthCheckResult,
    OperationRequest,
    OperationResult,
)
from src.integrations.helm.executor import HelmCLIExecutor
from src.integrations.helm.models import validate_helm_namespace, validate_helm_release_name
from src.services.job_service import JobService
from src.services.persistence import CloudForgeStore
from src.utils.errors import AuthorizationError, ExternalIntegrationError, NotFoundError, PreconditionError, ValidationError
from src.utils.provenance import utc_now_iso


REPO_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")


class HelmAdapter(BaseIntegrationAdapter):
    """Unified Helm adapter supporting LIVE CLI and LOCAL_SIMULATED release management."""

    name = "helm"

    def __init__(
        self,
        store: CloudForgeStore,
        job_service: JobService,
        mode_fn: Callable[[], str],
        k8s_manager: Optional[KubernetesHelmManager] = None,
        executor: Optional[HelmCLIExecutor] = None,
    ):
        super().__init__(store=store, job_service=job_service, mode_fn=mode_fn)
        self.k8s_manager = k8s_manager or KubernetesHelmManager()
        self.executor = executor or HelmCLIExecutor(
            job_service=job_service,
            helm_dir=self.k8s_manager.helm_dir,
        )

    def validate_configuration(self) -> Dict[str, Any]:
        chart_path = os.path.join(self.k8s_manager.helm_dir, "Chart.yaml")
        has_chart = os.path.exists(chart_path)
        helm_bin = self.executor.find_binary()
        mode = self.current_mode()
        return {
            "integration": self.name,
            "mode": mode,
            "helm_dir": self.k8s_manager.helm_dir,
            "chart_exists": has_chart,
            "binary_path": helm_bin,
            "valid": has_chart and (mode == "local_simulated" or helm_bin is not None),
        }

    def health_check(self) -> HealthCheckResult:
        t0 = time.perf_counter()
        mode = self.current_mode()
        chart_path = os.path.join(self.k8s_manager.helm_dir, "Chart.yaml")
        if not os.path.exists(chart_path):
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.MISCONFIGURED,
                mode=mode,
                detail=f"Chart.yaml missing in {self.k8s_manager.helm_dir}",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error_classification="MISCONFIGURED",
            )
        installed, ver, detail = self.executor.detect_version(timeout_seconds=2)
        latency = (time.perf_counter() - t0) * 1000.0
        if installed:
            return HealthCheckResult(self.name, AdapterHealthStatus.LIVE, mode, detail, version=ver, latency_ms=latency)
        if mode == "local_simulated":
            return HealthCheckResult(
                self.name,
                AdapterHealthStatus.SIMULATED,
                mode,
                "helm binary not installed on host (local simulation active)",
                latency_ms=latency,
            )
        return HealthCheckResult(
            self.name,
            AdapterHealthStatus.UNAVAILABLE,
            mode,
            "helm binary not installed on PATH",
            latency_ms=latency,
            error_classification="NOT_INSTALLED",
        )

    def get_capabilities(self) -> List[AdapterCapability]:
        return [
            AdapterCapability("version", "Detect Helm binary version", "helm:read", auto_retry_safe=True),
            AdapterCapability("repo_list", "List configured Helm repositories", "helm:read", auto_retry_safe=True),
            AdapterCapability("repo_add", "Add a Helm chart repository", "helm:deploy", mutating=True),
            AdapterCapability("repo_update", "Update configured Helm repository indexes", "helm:deploy", mutating=True),
            AdapterCapability("chart_inspect", "Inspect Helm Chart metadata and values", "helm:read", auto_retry_safe=True),
            AdapterCapability("release_list", "List Helm releases", "helm:read", auto_retry_safe=True),
            AdapterCapability("install", "Install Helm release (supports dry-run)", "helm:deploy", mutating=True, supports_dry_run=True, uses_job_service=True),
            AdapterCapability("upgrade", "Upgrade Helm release (supports dry-run)", "helm:deploy", mutating=True, supports_dry_run=True, uses_job_service=True),
            AdapterCapability("rollback", "Rollback Helm release to prior revision", "helm:rollback", mutating=True, requires_approval=True, supports_dry_run=True, uses_job_service=True, auto_retry_safe=False),
            AdapterCapability("uninstall", "Uninstall Helm release from cluster", "helm:deploy", mutating=True, destructive=True, requires_approval=True, supports_dry_run=True, uses_job_service=True, auto_retry_safe=False),
            AdapterCapability("status", "Inspect release status", "helm:read", auto_retry_safe=True),
            AdapterCapability("history", "Inspect release revision history", "helm:read", auto_retry_safe=True),
            AdapterCapability("rendered_manifests", "Render Kubernetes manifests via helm template", "helm:read", auto_retry_safe=True),
        ]

    def execute_operation(self, req: OperationRequest) -> OperationResult:
        cap = self.get_capability(req.operation)
        # Enforce stricter production uninstall permission dynamically
        if req.operation == "uninstall" and req.environment == "production":
            if req.actor is None or "helm:uninstall_prod" not in req.actor.permissions:
                raise AuthorizationError("Production Helm uninstall requires 'helm:uninstall_prod' permission (Platform Administrator).")
        self.enforce_authorization_and_approval(req, cap)

        env = (req.environment or "local").strip().lower()
        ns = validate_helm_namespace(req.params.get("namespace") or f"cloudforge-{env}")
        release = validate_helm_release_name(req.params.get("release_name") or "cloudforge")
        expected_ctx = req.params.get("kube_context")
        mode = self.current_mode()
        exec_mode = "LIVE" if mode == "live" else "SIMULATED"
        prov = "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED"
        t0 = time.perf_counter()

        try:
            op = req.operation
            if op == "version":
                ok, ver, detail = self.executor.detect_version()
                res = OperationResult(self.name, op, "SUCCEEDED", "LIVE" if ok else "SIMULATED", "LIVE_MEASURED" if ok else "LOCAL_SIMULATED", {"installed": ok, "version": ver, "detail": detail}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "repo_list":
                res = self._op_repo_list(mode, exec_mode, prov, t0)
            elif op == "repo_add":
                res = self._op_repo_add(req, mode, exec_mode, prov, t0)
            elif op == "repo_update":
                res = self._op_repo_update(mode, exec_mode, prov, t0)
            elif op == "chart_inspect":
                res = self._op_chart_inspect(env, mode, exec_mode, prov, t0)
            elif op == "release_list":
                res = self._op_release_list(env, ns, expected_ctx, mode, exec_mode, prov, t0)
            elif op in {"install", "upgrade"}:
                res = self._op_install_or_upgrade(req, op, env, ns, release, expected_ctx, mode, exec_mode, prov, t0)
            elif op == "rollback":
                res = self._op_rollback(req, env, ns, release, expected_ctx, mode, exec_mode, prov, t0)
            elif op == "uninstall":
                res = self._op_uninstall(req, env, ns, release, expected_ctx, mode, exec_mode, prov, t0)
            elif op in {"status", "history"}:
                res = self._op_status_or_history(op, env, ns, release, expected_ctx, mode, exec_mode, prov, t0)
            elif op == "rendered_manifests":
                res = self._op_render_manifests(env, ns, release, mode, exec_mode, prov, t0)
            else:
                raise ValidationError(f"Unhandled Helm operation '{op}'.")
            self.record_operation_audit(req, cap, res, target_resource=release)
            return res
        except Exception as exc:
            err_res = OperationResult(self.name, req.operation, "FAILED", exec_mode, prov, {"error": str(exc)}, error_classification=type(exc).__name__, duration_ms=(time.perf_counter() - t0) * 1000.0)
            self.record_operation_audit(req, cap, err_res, target_resource=release, details={"error": str(exc)})
            raise

    def _op_repo_list(self, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if mode == "live":
            cli = self.executor.run_cli(["repo", "list", "-o", "json"], timeout_seconds=15)
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"helm repo list failed: {cli.stderr or cli.stdout}")
            repos = json.loads(cli.stdout) if cli.stdout.strip() else []
            return OperationResult(self.name, "repo_list", "SUCCEEDED", exec_mode, prov, {"repos": repos}, logs=cli.stdout, duration_ms=(time.perf_counter() - t0) * 1000.0)
        return OperationResult(self.name, "repo_list", "SUCCEEDED", exec_mode, prov, {"repos": [{"name": "cloudforge-local", "url": f"file://{self.k8s_manager.helm_dir}"}]}, duration_ms=(time.perf_counter() - t0) * 1000.0)

    def _op_repo_add(self, req: OperationRequest, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        rname = (req.params.get("name") or "").strip()
        rurl = (req.params.get("url") or "").strip()
        if not REPO_NAME_RE.match(rname):
            raise ValidationError(f"Invalid repository name '{rname}'.")
        if not rurl.startswith(("https://", "http://", "oci://")):
            raise ValidationError("Helm repository URL must start with https://, http://, or oci://.")
        if mode == "live":
            cli = self.executor.run_cli(["repo", "add", rname, rurl], timeout_seconds=30)
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"helm repo add failed: {cli.stderr or cli.stdout}")
            return OperationResult(self.name, "repo_add", "SUCCEEDED", exec_mode, prov, {"added": rname, "url": rurl}, logs=cli.stdout, duration_ms=(time.perf_counter() - t0) * 1000.0)
        return OperationResult(self.name, "repo_add", "SUCCEEDED", exec_mode, prov, {"added": rname, "url": rurl, "simulated": True}, duration_ms=(time.perf_counter() - t0) * 1000.0)

    def _op_repo_update(self, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if mode == "live":
            cli = self.executor.run_cli(["repo", "update"], timeout_seconds=60)
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"helm repo update failed: {cli.stderr or cli.stdout}")
            return OperationResult(self.name, "repo_update", "SUCCEEDED", exec_mode, prov, {"updated": True}, logs=cli.stdout, duration_ms=(time.perf_counter() - t0) * 1000.0)
        return OperationResult(self.name, "repo_update", "SUCCEEDED", exec_mode, prov, {"updated": True, "simulated": True}, duration_ms=(time.perf_counter() - t0) * 1000.0)

    def _op_chart_inspect(self, env: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        values = self.k8s_manager.load_helm_values(env)
        chart_yaml_path = os.path.join(self.k8s_manager.helm_dir, "Chart.yaml")
        with open(chart_yaml_path, "r", encoding="utf-8") as f:
            chart_meta = yaml.safe_load(f) or {}
        logs = ""
        if mode == "live":
            cli = self.executor.run_cli(["show", "chart", self.k8s_manager.helm_dir], timeout_seconds=20)
            logs = cli.stdout
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"helm show chart failed: {cli.stderr or cli.stdout}")
            chart_meta = yaml.safe_load(cli.stdout) or chart_meta
        return OperationResult(self.name, "chart_inspect", "SUCCEEDED", exec_mode, prov, {"chart": chart_meta, "values": values}, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0)

    def _op_release_list(self, env: str, ns: str, expected_ctx: Optional[str], mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if mode == "live":
            cli = self.executor.run_cli(["list", "-o", "json"], namespace=ns, expected_context=expected_ctx, timeout_seconds=20)
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"helm list failed: {cli.stderr or cli.stdout}")
            releases = json.loads(cli.stdout) if cli.stdout.strip() else []
            return OperationResult(self.name, "release_list", "SUCCEEDED", exec_mode, prov, {"releases": releases, "namespace": ns}, duration_ms=(time.perf_counter() - t0) * 1000.0)
        with self.store.connect() as conn:
            releases = [dict(r) for r in conn.execute("SELECT release_name, chart_name, chart_version, revision, status, deployed_at FROM helm_releases WHERE environment = ? ORDER BY revision DESC", (env,)).fetchall()]
        return OperationResult(self.name, "release_list", "SUCCEEDED", exec_mode, prov, {"releases": releases, "namespace": ns}, duration_ms=(time.perf_counter() - t0) * 1000.0)

    def _op_install_or_upgrade(
        self, req: OperationRequest, op: str, env: str, ns: str, release: str, expected_ctx: Optional[str], mode: str, exec_mode: str, prov: str, t0: float
    ) -> OperationResult:
        with self.store.connect() as conn:
            cluster = conn.execute("SELECT id, status FROM kubernetes_clusters WHERE environment = ?", (env,)).fetchone()
        if not cluster or cluster["status"] == "NOT_DEPLOYED":
            if mode == "local_simulated":
                raise PreconditionError(f"Cluster infrastructure for '{env}' is not provisioned. Apply Terraform first.")

        lock_key = f"helm:{env}:{release}"
        job_id = None if req.dry_run else self.job_service.create_job(req.actor, f"helm_{op}", lock_key, snapshot={"environment": env, "release": release})
        values = self.k8s_manager.load_helm_values(env)
        if "replica_count" in req.params:
            values["replicaCount"] = int(req.params["replica_count"])

        try:
            logs = ""
            if mode == "live":
                cli_args = (
                    ["upgrade", "--install", release, self.k8s_manager.helm_dir, "--atomic", "--wait"]
                    if op == "upgrade"
                    else ["install", release, self.k8s_manager.helm_dir, "--wait"]
                )
                if req.dry_run:
                    cli_args.append("--dry-run")
                cli = self.executor.run_cli(
                    cli_args,
                    namespace=ns,
                    expected_context=expected_ctx,
                    require_cluster_context=True,
                    job_id=job_id,
                    timeout_seconds=req.timeout_seconds,
                )
                logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
                if cli.returncode != 0:
                    raise ExternalIntegrationError(f"helm {op} failed: {cli.stderr or cli.stdout}")

            if req.dry_run:
                return OperationResult(self.name, op, "SUCCEEDED", exec_mode, "HYPOTHETICAL_ESTIMATE", {"dry_run": True, "release_name": release, "namespace": ns, "values": values}, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0)

            now_iso = utc_now_iso()
            with self.store.connect(immediate=True) as conn:
                if cluster:
                    prev = conn.execute("SELECT MAX(revision) AS r FROM helm_releases WHERE cluster_id = ? AND release_name = ?", (cluster["id"], release)).fetchone()
                    next_rev = int(prev["r"] or 0) + 1
                    conn.execute("UPDATE helm_releases SET status = 'SUPERSEDED' WHERE cluster_id = ? AND release_name = ? AND status = 'DEPLOYED'", (cluster["id"], release))
                    conn.execute(
                        """
                        INSERT INTO helm_releases (
                            id, cluster_id, deployment_id, release_name, chart_name, chart_version, revision,
                            previous_revision, environment, values_merged_json, status, provenance, deployed_by, deployed_at
                        ) VALUES (?, ?, ?, ?, 'enterprise-platform', '1.2.0', ?, ?, ?, ?, 'DEPLOYED', ?, ?, ?)
                        """,
                        (str(uuid.uuid4()), cluster["id"], req.params.get("deployment_id"), release, next_rev, next_rev - 1 if next_rev > 1 else None, env, json.dumps(values), prov, req.actor.user_id, now_iso),
                    )
                else:
                    next_rev = 1
            self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result={"release_name": release, "revision": next_rev})
            return OperationResult(
                self.name, op, "SUCCEEDED", exec_mode, prov,
                {"release_name": release, "namespace": ns, "revision": next_rev, "status": "DEPLOYED"},
                job_id=job_id, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            if job_id:
                self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _op_rollback(self, req: OperationRequest, env: str, ns: str, release: str, expected_ctx: Optional[str], mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        target_rev = int(req.params.get("target_revision", 1))
        lock_key = f"helm:{env}:{release}"
        job_id = None if req.dry_run else self.job_service.create_job(req.actor, "helm_rollback", lock_key, snapshot={"environment": env, "release": release, "target_revision": target_rev})
        try:
            logs = ""
            if mode == "live":
                cli_args = ["rollback", release, str(target_rev), "--wait"]
                if req.dry_run:
                    cli_args.append("--dry-run")
                cli = self.executor.run_cli(
                    cli_args, namespace=ns, expected_context=expected_ctx, require_cluster_context=True, job_id=job_id, timeout_seconds=req.timeout_seconds
                )
                logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
                if cli.returncode != 0:
                    raise ExternalIntegrationError(f"helm rollback failed: {cli.stderr or cli.stdout}")
            if req.dry_run:
                return OperationResult(self.name, "rollback", "SUCCEEDED", exec_mode, "HYPOTHETICAL_ESTIMATE", {"dry_run": True, "release_name": release, "target_revision": target_rev}, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0)

            with self.store.connect(immediate=True) as conn:
                old_row = conn.execute("SELECT * FROM helm_releases WHERE environment = ? AND release_name = ? AND revision = ?", (env, release, target_rev)).fetchone()
                new_rev = target_rev + 1
                if old_row:
                    cur_max = conn.execute("SELECT MAX(revision) AS r FROM helm_releases WHERE cluster_id = ? AND release_name = ?", (old_row["cluster_id"], release)).fetchone()["r"] or 0
                    new_rev = int(cur_max) + 1
                    conn.execute("UPDATE helm_releases SET status = 'SUPERSEDED' WHERE cluster_id = ? AND release_name = ? AND status = 'DEPLOYED'", (old_row["cluster_id"], release))
                    conn.execute(
                        "INSERT INTO helm_releases (id, cluster_id, release_name, chart_name, chart_version, revision, previous_revision, environment, values_merged_json, status, provenance, deployed_by, deployed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'DEPLOYED', ?, ?, ?)",
                        (str(uuid.uuid4()), old_row["cluster_id"], release, old_row["chart_name"], old_row["chart_version"], new_rev, target_rev, env, old_row["values_merged_json"], prov, req.actor.user_id, utc_now_iso()),
                    )
            self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result={"new_revision": new_rev})
            return OperationResult(self.name, "rollback", "SUCCEEDED", exec_mode, prov, {"release_name": release, "rolled_back_to": target_rev, "new_revision": new_rev}, job_id=job_id, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0)
        except Exception as exc:
            if job_id:
                self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _op_uninstall(self, req: OperationRequest, env: str, ns: str, release: str, expected_ctx: Optional[str], mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if req.params.get("confirm_text") != release:
            raise ValidationError(f"Confirmation failed: type exact release name '{release}'.")
        lock_key = f"helm:{env}:{release}"
        job_id = None if req.dry_run else self.job_service.create_job(req.actor, "helm_uninstall", lock_key, snapshot={"environment": env, "release": release})
        try:
            logs = ""
            if mode == "live":
                cli_args = ["uninstall", release, "--wait"]
                if req.dry_run:
                    cli_args.append("--dry-run")
                cli = self.executor.run_cli(
                    cli_args, namespace=ns, expected_context=expected_ctx, require_cluster_context=True, job_id=job_id, timeout_seconds=req.timeout_seconds
                )
                logs = cli.stdout + ("\n" + cli.stderr if cli.stderr else "")
                if cli.returncode != 0:
                    raise ExternalIntegrationError(f"helm uninstall failed: {cli.stderr or cli.stdout}")
            if req.dry_run:
                return OperationResult(self.name, "uninstall", "SUCCEEDED", exec_mode, "HYPOTHETICAL_ESTIMATE", {"dry_run": True, "release_name": release}, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0)
            with self.store.connect(immediate=True) as conn:
                conn.execute("UPDATE helm_releases SET status = 'UNINSTALLED' WHERE environment = ? AND release_name = ? AND status = 'DEPLOYED'", (env, release))
            self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result={"uninstalled": release})
            return OperationResult(self.name, "uninstall", "SUCCEEDED", exec_mode, prov, {"release_name": release, "status": "UNINSTALLED"}, job_id=job_id, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0)
        except Exception as exc:
            if job_id:
                self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _op_status_or_history(self, op: str, env: str, ns: str, release: str, expected_ctx: Optional[str], mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if mode == "live":
            cli = self.executor.run_cli([op, release, "-o", "json"], namespace=ns, expected_context=expected_ctx, timeout_seconds=20)
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"helm {op} failed: {cli.stderr or cli.stdout}")
            parsed = json.loads(cli.stdout) if cli.stdout.strip() else {}
            return OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"release_name": release, op: parsed}, duration_ms=(time.perf_counter() - t0) * 1000.0)
        with self.store.connect() as conn:
            rows = [dict(r) for r in conn.execute("SELECT revision, previous_revision, status, deployed_at FROM helm_releases WHERE environment = ? AND release_name = ? ORDER BY revision DESC", (env, release)).fetchall()]
        if not rows:
            raise NotFoundError(f"Helm release '{release}' not found in '{env}'.")
        return OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"release_name": release, "status": rows[0]["status"], "history": rows}, duration_ms=(time.perf_counter() - t0) * 1000.0)

    def _op_render_manifests(self, env: str, ns: str, release: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if mode == "live":
            cli = self.executor.run_cli(["template", release, self.k8s_manager.helm_dir], namespace=ns, timeout_seconds=30)
            if cli.returncode != 0:
                raise ExternalIntegrationError(f"helm template failed: {cli.stderr or cli.stdout}")
            return OperationResult(self.name, "rendered_manifests", "SUCCEEDED", exec_mode, prov, {"manifests": {"all.yaml": cli.stdout}}, logs=cli.stdout[:2000], duration_ms=(time.perf_counter() - t0) * 1000.0)
        rendered = self.k8s_manager.render_templates_yaml(environment=env, release_name=release)
        return OperationResult(self.name, "rendered_manifests", "SUCCEEDED", exec_mode, prov, {"manifests": rendered}, duration_ms=(time.perf_counter() - t0) * 1000.0)
