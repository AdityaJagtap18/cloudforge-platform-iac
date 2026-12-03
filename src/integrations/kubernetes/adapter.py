"""
Phase 2 Kubernetes Adapter supporting real Python SDK operations and safe local simulation.
Enforces PDB checks, critical system-pod protection, RBAC, JobService locking, and audit trails.
"""

import json
import os
import time
from typing import Any, Callable, Dict, List, Optional

from src.core.k8s_helm_manager import KubernetesHelmManager
from src.integrations.base import (
    AdapterCapability,
    AdapterHealthStatus,
    BaseIntegrationAdapter,
    HealthCheckResult,
    OperationRequest,
    OperationResult,
)
from src.integrations.kubernetes.executor import KubernetesSDKExecutor
from src.integrations.kubernetes.models import (
    ensure_not_critical_system_workload,
    validate_k8s_identifier,
)
from src.services.job_service import JobService
from src.services.persistence import CloudForgeStore
from src.utils.errors import NotFoundError, PreconditionError, ValidationError
from src.utils.provenance import utc_now_iso


class KubernetesAdapter(BaseIntegrationAdapter):
    """Unified Kubernetes adapter supporting LIVE Python SDK calls and LOCAL_SIMULATED state."""

    name = "kubernetes"

    def __init__(
        self,
        store: CloudForgeStore,
        job_service: JobService,
        mode_fn: Callable[[], str],
        k8s_manager: Optional[KubernetesHelmManager] = None,
        executor: Optional[KubernetesSDKExecutor] = None,
    ):
        super().__init__(store=store, job_service=job_service, mode_fn=mode_fn)
        self.k8s_manager = k8s_manager or KubernetesHelmManager()
        self.executor = executor or KubernetesSDKExecutor()

    def validate_configuration(self) -> Dict[str, Any]:
        mode = self.current_mode()
        kc_ok, kc_detail = self.executor.validate_kubeconfig_file()
        return {
            "integration": self.name,
            "mode": mode,
            "kubeconfig_valid": kc_ok,
            "valid": kc_ok or mode == "local_simulated",
            "detail": kc_detail,
        }

    def health_check(self) -> HealthCheckResult:
        t0 = time.perf_counter()
        mode = self.current_mode()
        kc_path = self.executor.resolve_kubeconfig_path()
        if not os.path.exists(kc_path):
            latency = (time.perf_counter() - t0) * 1000.0
            if mode == "local_simulated":
                return HealthCheckResult(
                    integration=self.name,
                    status=AdapterHealthStatus.SIMULATED,
                    mode=mode,
                    detail="No kubeconfig found (local simulation active)",
                    latency_ms=latency,
                )
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.UNAVAILABLE,
                mode=mode,
                detail=f"No kubeconfig found at {kc_path}",
                latency_ms=latency,
                error_classification="NO_KUBECONFIG",
            )

        kc_valid, kc_detail = self.executor.validate_kubeconfig_file()
        if not kc_valid:
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.MISCONFIGURED,
                mode=mode,
                detail=kc_detail,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error_classification="MISCONFIGURED",
            )

        try:
            ver, res_count = self.executor.get_cluster_version_and_health(timeout_s=1.5)
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.LIVE,
                mode=mode,
                detail=f"API reachable ({res_count} core resources via {os.path.basename(kc_path)})",
                version=ver,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            latency = (time.perf_counter() - t0) * 1000.0
            if mode == "local_simulated":
                return HealthCheckResult(
                    integration=self.name,
                    status=AdapterHealthStatus.SIMULATED,
                    mode=mode,
                    detail=f"kubeconfig valid ({os.path.basename(kc_path)}), cluster unreachable (local simulation active): {str(exc)[:100]}",
                    latency_ms=latency,
                )
            return HealthCheckResult(
                integration=self.name,
                status=AdapterHealthStatus.UNAVAILABLE,
                mode=mode,
                detail=f"kubeconfig valid ({os.path.basename(kc_path)}), cluster unreachable: {str(exc)[:110]}",
                latency_ms=latency,
                error_classification=type(exc).__name__,
            )

    def get_capabilities(self) -> List[AdapterCapability]:
        return [
            AdapterCapability("cluster_info", "Inspect cluster connectivity and metadata", "k8s:read", auto_retry_safe=True),
            AdapterCapability("version", "Retrieve Kubernetes control plane version", "k8s:read", auto_retry_safe=True),
            AdapterCapability("list_nodes", "List worker nodes, conditions, and resource usage", "k8s:read", auto_retry_safe=True),
            AdapterCapability("list_namespaces", "List cluster namespaces", "k8s:read", auto_retry_safe=True),
            AdapterCapability("list_pods", "List pods in target namespace", "k8s:read", auto_retry_safe=True),
            AdapterCapability("list_deployments", "List deployments and replica counts", "k8s:read", auto_retry_safe=True),
            AdapterCapability("list_services", "List Kubernetes services", "k8s:read", auto_retry_safe=True),
            AdapterCapability("list_events", "List recent namespace events", "k8s:read", auto_retry_safe=True),
            AdapterCapability("resource_health", "Summarize cluster workload health", "k8s:read", auto_retry_safe=True),
            AdapterCapability("scale_deployment", "Scale deployment replicas cleanly", "k8s:write", mutating=True, supports_dry_run=True),
            AdapterCapability("restart_deployment", "Trigger rolling restart on deployment", "k8s:write", mutating=True, supports_dry_run=True),
            AdapterCapability("rollout_status", "Inspect deployment rollout progress", "k8s:read", auto_retry_safe=True),
            AdapterCapability("pod_logs", "Fetch bounded pod logs", "k8s:read", auto_retry_safe=True),
            AdapterCapability("describe_resource", "Describe sanitized Pod/Deployment/Service object", "k8s:read", auto_retry_safe=True),
            AdapterCapability(
                "delete_pod",
                "Delete non-system pod with graceful termination",
                "k8s:write",
                mutating=True,
                destructive=True,
                requires_approval=True,
                supports_dry_run=True,
            ),
            AdapterCapability("cordon_node", "Mark worker node unschedulable", "node:drain", mutating=True, supports_dry_run=True),
            AdapterCapability("uncordon_node", "Mark worker node schedulable", "node:drain", mutating=True, supports_dry_run=True),
            AdapterCapability(
                "drain_node",
                "PDB-aware node drain using Eviction API",
                "node:drain",
                mutating=True,
                destructive=True,
                requires_approval=True,
                supports_dry_run=True,
                uses_job_service=True,
                auto_retry_safe=False,
            ),
        ]

    def execute_operation(self, req: OperationRequest) -> OperationResult:
        cap = self.get_capability(req.operation)
        self.enforce_authorization_and_approval(req, cap)
        env = validate_k8s_identifier(req.environment or "local", "environment")
        ns = validate_k8s_identifier(req.params.get("namespace") or f"cloudforge-{env}", "namespace")
        mode = self.current_mode()
        exec_mode = "LIVE" if mode == "live" else "SIMULATED"
        prov = "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED"
        t0 = time.perf_counter()

        try:
            op = req.operation
            if op in {"cluster_info", "version", "resource_health"}:
                res = self._op_cluster_summary(op, env, ns, mode, exec_mode, prov, t0)
            elif op == "list_nodes":
                nodes = self.executor.list_nodes_with_metrics() if mode == "live" else self._sim_nodes(env)
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"nodes": nodes}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "list_namespaces":
                namespaces = self.executor.list_namespaces() if mode == "live" else [f"cloudforge-{env}", "default"]
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"namespaces": namespaces}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "list_pods":
                pods = self.executor.list_pods(ns) if mode == "live" else self._sim_pods(env, ns)
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"pods": pods, "namespace": ns}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "list_deployments":
                deps = self.executor.list_deployments(ns) if mode == "live" else self._sim_deployments(env, ns)
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"deployments": deps, "namespace": ns}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "list_services":
                svcs = self.executor.list_services(ns) if mode == "live" else [{"name": "cloudforge-api", "namespace": ns, "type": "ClusterIP", "cluster_ip": "10.96.10.20"}]
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"services": svcs, "namespace": ns}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "list_events":
                evs = self.executor.list_events(ns, limit=int(req.params.get("limit", 40))) if mode == "live" else self._sim_events(limit=int(req.params.get("limit", 40)))
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"events": evs, "namespace": ns}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "scale_deployment":
                name = req.params.get("name", "cloudforge-api")
                replicas = int(req.params.get("replicas", 3))
                data = self.executor.scale_deployment(ns, name, replicas, dry_run=req.dry_run) if mode == "live" else {"namespace": ns, "deployment": name, "desired_replicas": replicas, "dry_run": req.dry_run}
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, "HYPOTHETICAL_ESTIMATE" if req.dry_run else prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "restart_deployment":
                name = req.params.get("name", "cloudforge-api")
                data = self.executor.restart_deployment(ns, name, dry_run=req.dry_run) if mode == "live" else {"namespace": ns, "deployment": name, "restarted_at": utc_now_iso(), "dry_run": req.dry_run}
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, "HYPOTHETICAL_ESTIMATE" if req.dry_run else prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "rollout_status":
                name = req.params.get("name", "cloudforge-api")
                data = self.executor.rollout_status(ns, name) if mode == "live" else {"namespace": ns, "deployment": name, "desired_replicas": 3, "ready_replicas": 3, "rollout_complete": True}
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "pod_logs":
                pod_name = req.params.get("pod_name")
                if not pod_name:
                    raise ValidationError("pod_name is required for pod_logs.")
                logs = self.executor.pod_logs(ns, pod_name, tail_lines=int(req.params.get("tail_lines", 200))) if mode == "live" else f"[simulated] {ns}/{pod_name}: server healthy on :8080"
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"namespace": ns, "pod_name": pod_name}, logs=logs, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "describe_resource":
                kind = req.params.get("kind", "pod")
                rname = req.params.get("name")
                if not rname:
                    raise ValidationError("name is required for describe_resource.")
                data = self.executor.describe_resource(kind, ns, rname) if mode == "live" else {"kind": kind, "metadata": {"name": rname, "namespace": ns}}
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, {"resource": data}, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "delete_pod":
                pod_name = req.params.get("pod_name")
                if not pod_name:
                    raise ValidationError("pod_name is required for delete_pod.")
                ensure_not_critical_system_workload(ns, pod_name)
                grace = int(req.params.get("grace_period_seconds", 30))
                data = self.executor.delete_pod(ns, pod_name, grace_period_seconds=grace, dry_run=req.dry_run) if mode == "live" else {"namespace": ns, "pod": pod_name, "deleted": not req.dry_run, "dry_run": req.dry_run}
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, "HYPOTHETICAL_ESTIMATE" if req.dry_run else prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op in {"cordon_node", "uncordon_node"}:
                node_name = req.params.get("node_name")
                if not node_name:
                    raise ValidationError(f"node_name is required for {op}.")
                sched = op == "uncordon_node"
                data = self.executor.set_node_schedulable(node_name, sched, dry_run=req.dry_run) if mode == "live" else self._sim_node_sched(env, node_name, sched, req.dry_run)
                res = OperationResult(self.name, op, "SUCCEEDED", exec_mode, "HYPOTHETICAL_ESTIMATE" if req.dry_run else prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)
            elif op == "drain_node":
                node_name = req.params.get("node_name")
                if not node_name:
                    raise ValidationError("node_name is required for drain_node.")
                grace = int(req.params.get("grace_period_seconds", 30))
                res = self._op_drain(req, env, node_name, grace, mode, exec_mode, prov, t0)
            else:
                raise ValidationError(f"Unhandled Kubernetes operation '{op}'.")

            self.record_operation_audit(req, cap, res, target_resource=req.params.get("node_name") or req.params.get("name") or ns)
            return res
        except Exception as exc:
            err_res = OperationResult(
                self.name, req.operation, "FAILED", exec_mode, prov, {"error": str(exc)}, error_classification=type(exc).__name__, duration_ms=(time.perf_counter() - t0) * 1000.0
            )
            self.record_operation_audit(req, cap, err_res, target_resource=ns, details={"error": str(exc)})
            raise

    def _op_cluster_summary(self, op: str, env: str, ns: str, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        if mode == "live":
            ver, res_count = self.executor.get_cluster_version_and_health(timeout_s=2.0)
            nodes = self.executor.list_nodes_with_metrics()
            data = {"environment": env, "namespace": ns, "version": ver, "api_resources_count": res_count, "node_count": len(nodes), "healthy_nodes": sum(1 for n in nodes if n["condition"] == "Ready")}
        else:
            with self.store.connect() as conn:
                cl = conn.execute("SELECT * FROM kubernetes_clusters WHERE environment = ?", (env,)).fetchone()
            nodes = json.loads(cl["nodes_snapshot_json"]) if cl else []
            data = {"environment": env, "namespace": ns, "version": "v1.29.0-simulated", "status": cl["status"] if cl else "NOT_DEPLOYED", "node_count": len(nodes)}
        return OperationResult(self.name, op, "SUCCEEDED", exec_mode, prov, data, duration_ms=(time.perf_counter() - t0) * 1000.0)

    def _op_drain(self, req: OperationRequest, env: str, node_name: str, grace: int, mode: str, exec_mode: str, prov: str, t0: float) -> OperationResult:
        lock_key = f"k8s:drain:{env}:{node_name}"
        job_id = None if req.dry_run else self.job_service.create_job(req.actor, "k8s_drain", lock_key, snapshot={"environment": env, "node_name": node_name})
        try:
            if mode == "live":
                data = self.executor.drain_node(node_name, grace_period_seconds=grace, dry_run=req.dry_run)
            else:
                data = self._sim_node_drain(env, node_name, req.dry_run)
            if job_id:
                self.job_service.finish_job(job_id, lock_key, "SUCCEEDED", result=data)
            return OperationResult(
                self.name,
                "drain_node",
                "SUCCEEDED",
                exec_mode,
                "HYPOTHETICAL_ESTIMATE" if req.dry_run else prov,
                data,
                job_id=job_id,
                before_ref=f"{node_name}:schedulable={data.get('was_schedulable', True)}",
                after_ref=f"{node_name}:schedulable={data.get('schedulable', False)}",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            if job_id:
                self.job_service.finish_job(job_id, lock_key, "FAILED", error=str(exc))
            raise

    def _sim_nodes(self, env: str) -> List[Dict[str, Any]]:
        with self.store.connect() as conn:
            cl = conn.execute("SELECT nodes_snapshot_json FROM kubernetes_clusters WHERE environment = ?", (env,)).fetchone()
        return json.loads(cl["nodes_snapshot_json"]) if cl else []

    def _sim_pods(self, env: str, ns: str) -> List[Dict[str, Any]]:
        nodes = self._sim_nodes(env)
        return [{"name": f"cloudforge-api-{i}", "namespace": ns, "phase": "Running", "node_name": nodes[i % len(nodes)]["node"] if nodes else "local-node"} for i in range(3)]

    def _sim_deployments(self, env: str, ns: str) -> List[Dict[str, Any]]:
        with self.store.connect() as conn:
            rel = conn.execute("SELECT release_name, status FROM helm_releases WHERE environment = ? ORDER BY revision DESC LIMIT 1", (env,)).fetchone()
        if not rel:
            return []
        return [{"name": rel["release_name"], "namespace": ns, "desired_replicas": 3, "ready_replicas": 3, "status": rel["status"]}]

    def _sim_events(self, limit: int = 40) -> List[Dict[str, Any]]:
        with self.store.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT timestamp, actor_username, domain, action, resource_id, outcome FROM audit_events WHERE domain IN ('k8s', 'helm', 'chaos') ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()]

    def _sim_node_sched(self, env: str, node_name: str, schedulable: bool, dry_run: bool) -> Dict[str, Any]:
        with self.store.connect(immediate=True) as conn:
            cl = conn.execute("SELECT * FROM kubernetes_clusters WHERE environment = ?", (env,)).fetchone()
            if not cl:
                raise NotFoundError(f"Cluster '{env}' is not deployed.")
            nodes = json.loads(cl["nodes_snapshot_json"])
            target = next((n for n in nodes if n["node"] == node_name), None)
            if not target:
                raise NotFoundError(f"Node '{node_name}' not found.")
            was = bool(target.get("schedulable", True))
            if not schedulable:
                others = [n for n in nodes if n["node"] != node_name and n.get("schedulable", True) and n.get("condition") == "Ready"]
                if not others:
                    raise PreconditionError("Cannot cordon last healthy schedulable node.")
            if not dry_run:
                target["schedulable"] = schedulable
                if schedulable:
                    target["condition"] = "Ready"
                conn.execute("UPDATE kubernetes_clusters SET nodes_snapshot_json = ?, last_synced_at = ? WHERE id = ?", (json.dumps(nodes), utc_now_iso(), cl["id"]))
        return {"node_name": node_name, "was_schedulable": was, "schedulable": schedulable, "dry_run": dry_run}

    def _sim_node_drain(self, env: str, node_name: str, dry_run: bool) -> Dict[str, Any]:
        with self.store.connect(immediate=True) as conn:
            cl = conn.execute("SELECT * FROM kubernetes_clusters WHERE environment = ?", (env,)).fetchone()
            if not cl:
                raise NotFoundError(f"Cluster '{env}' is not deployed.")
            nodes = json.loads(cl["nodes_snapshot_json"])
            target = next((n for n in nodes if n["node"] == node_name), None)
            if not target:
                raise NotFoundError(f"Node '{node_name}' not found.")
            others = [n for n in nodes if n["node"] != node_name and n.get("schedulable", True) and n.get("condition") == "Ready"]
            if not others:
                raise PreconditionError("Cannot drain the last healthy schedulable worker node (PDB safeguard).")
            migrated = int(target.get("pods", 0))
            if dry_run:
                return {"node_name": node_name, "dry_run": True, "would_evict_count": migrated, "was_schedulable": bool(target.get("schedulable", True))}
            was = bool(target.get("schedulable", True))
            target["schedulable"] = False
            target["pods"] = 0
            for idx in range(migrated):
                others[idx % len(others)]["pods"] = others[idx % len(others)].get("pods", 0) + 1
            conn.execute("UPDATE kubernetes_clusters SET nodes_snapshot_json = ?, last_synced_at = ? WHERE id = ?", (json.dumps(nodes), utc_now_iso(), cl["id"]))
        return {"node_name": node_name, "was_schedulable": was, "schedulable": False, "migrated_pods_count": migrated}
