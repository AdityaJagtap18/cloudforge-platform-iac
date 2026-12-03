"""
Real Kubernetes Python SDK executor (`kubernetes.client`) handling version discovery,
workloads, bounded pod logs, PodDisruptionBudget inspection, and safe eviction drains.
"""

from datetime import datetime, timezone
import os
from typing import Any, Dict, List, Optional, Tuple
import yaml

from src.integrations.kubernetes.models import (
    PROTECTED_SYSTEM_NAMESPACES,
    ensure_not_critical_system_workload,
    validate_k8s_identifier,
)
from src.utils.errors import ExternalIntegrationError, PreconditionError, ValidationError


class KubernetesSDKExecutor:
    """Thin wrapper over official kubernetes.client APIs."""

    def __init__(self, kubeconfig_path: Optional[str] = None, context: Optional[str] = None):
        self.kubeconfig_path = kubeconfig_path
        self.context = context

    def resolve_kubeconfig_path(self) -> str:
        return os.path.expanduser(self.kubeconfig_path or os.environ.get("KUBECONFIG", "~/.kube/config"))

    def validate_kubeconfig_file(self) -> Tuple[bool, str]:
        path = self.resolve_kubeconfig_path()
        if not os.path.exists(path):
            return False, f"kubeconfig file not found at {path}"
        try:
            with open(path, "r", encoding="utf-8") as f:
                doc = yaml.safe_load(f)
            if not isinstance(doc, dict) or doc.get("kind") != "Config":
                return False, f"Invalid kubeconfig YAML schema ({os.path.basename(path)})"
            return True, path
        except Exception as exc:
            return False, f"Malformed kubeconfig ({os.path.basename(path)}): {exc}"

    def _clients(self):
        from kubernetes import client as k8s_client, config as k8s_config

        path = self.resolve_kubeconfig_path()
        try:
            if os.path.exists(path):
                if self.context:
                    k8s_config.load_kube_config(config_file=path, context=self.context)
                else:
                    k8s_config.load_kube_config(config_file=path)
            else:
                k8s_config.load_incluster_config()
        except Exception as exc:
            raise ExternalIntegrationError(f"Failed to load Kubernetes configuration: {exc}") from exc

        return (
            k8s_client,
            k8s_client.VersionApi(),
            k8s_client.CoreV1Api(),
            k8s_client.AppsV1Api(),
            k8s_client.PolicyV1Api(),
            k8s_client.CustomObjectsApi(),
        )

    def get_cluster_version_and_health(self, timeout_s: float = 1.5) -> Tuple[Optional[str], int]:
        _, ver_api, core_v1, _, _, _ = self._clients()
        res = core_v1.get_api_resources(_request_timeout=timeout_s)
        res_count = len(getattr(res, "resources", []) or [])
        ver: Optional[str] = None
        try:
            v_info = ver_api.get_code(_request_timeout=timeout_s)
            ver = getattr(v_info, "git_version", None)
        except Exception:
            ver = None
        return ver, res_count

    def list_nodes_with_metrics(self) -> List[Dict[str, Any]]:
        _, _, core_v1, _, _, custom_api = self._clients()
        node_list = core_v1.list_node(_request_timeout=3.0)
        metrics_by_node: Dict[str, Dict[str, str]] = {}
        try:
            raw_m = custom_api.list_cluster_custom_object("metrics.k8s.io", "v1beta1", "nodes")
            for item in raw_m.get("items", []):
                m_name = item["metadata"]["name"]
                metrics_by_node[m_name] = item.get("usage", {})
        except Exception:
            pass

        out = []
        for n in node_list.items:
            name = n.metadata.name
            conds = {c.type: c.status for c in (n.status.conditions or [])}
            ready = conds.get("Ready") == "True"
            usage = metrics_by_node.get(name, {})
            out.append({
                "node": name,
                "schedulable": not bool(n.spec.unschedulable),
                "condition": "Ready" if ready else "NotReady",
                "kubelet_version": getattr(n.status.node_info, "kubelet_version", ""),
                "cpu_usage": usage.get("cpu"),
                "memory_usage": usage.get("memory"),
            })
        return out

    def list_namespaces(self) -> List[str]:
        _, _, core_v1, _, _, _ = self._clients()
        return [ns.metadata.name for ns in core_v1.list_namespace(_request_timeout=3.0).items]

    def list_pods(self, namespace: str) -> List[Dict[str, Any]]:
        ns = validate_k8s_identifier(namespace, "namespace")
        _, _, core_v1, _, _, _ = self._clients()
        pods = core_v1.list_namespaced_pod(ns, _request_timeout=3.0).items
        return [
            {
                "name": p.metadata.name,
                "namespace": p.metadata.namespace,
                "phase": p.status.phase,
                "node_name": p.spec.node_name,
                "pod_ip": p.status.pod_ip,
                "labels": dict(p.metadata.labels or {}),
            }
            for p in pods
        ]

    def list_deployments(self, namespace: str) -> List[Dict[str, Any]]:
        ns = validate_k8s_identifier(namespace, "namespace")
        _, _, _, apps_v1, _, _ = self._clients()
        deps = apps_v1.list_namespaced_deployment(ns, _request_timeout=3.0).items
        return [
            {
                "name": d.metadata.name,
                "namespace": d.metadata.namespace,
                "desired_replicas": int(d.spec.replicas or 0),
                "ready_replicas": int(d.status.ready_replicas or 0),
                "available_replicas": int(d.status.available_replicas or 0),
                "updated_replicas": int(d.status.updated_replicas or 0),
            }
            for d in deps
        ]

    def list_services(self, namespace: str) -> List[Dict[str, Any]]:
        ns = validate_k8s_identifier(namespace, "namespace")
        _, _, core_v1, _, _, _ = self._clients()
        svcs = core_v1.list_namespaced_service(ns, _request_timeout=3.0).items
        return [
            {
                "name": s.metadata.name,
                "namespace": s.metadata.namespace,
                "type": s.spec.type,
                "cluster_ip": s.spec.cluster_ip,
                "ports": [{"port": p.port, "target_port": str(p.target_port)} for p in (s.spec.ports or [])],
            }
            for s in svcs
        ]

    def list_events(self, namespace: str, limit: int = 50) -> List[Dict[str, Any]]:
        ns = validate_k8s_identifier(namespace, "namespace")
        _, _, core_v1, _, _, _ = self._clients()
        evs = core_v1.list_namespaced_event(ns, _request_timeout=3.0).items
        rows = [
            {
                "type": ev.type,
                "reason": ev.reason,
                "message": (ev.message or "")[:240],
                "involved_object": f"{ev.involved_object.kind}/{ev.involved_object.name}",
                "count": int(ev.count or 1),
                "last_timestamp": str(ev.last_timestamp or ""),
            }
            for ev in evs
        ]
        return rows[-limit:]

    def scale_deployment(self, namespace: str, name: str, replicas: int, dry_run: bool = False) -> Dict[str, Any]:
        ns = validate_k8s_identifier(namespace, "namespace")
        dep_name = validate_k8s_identifier(name, "deployment")
        if not (0 <= int(replicas) <= 100):
            raise ValidationError("replicas must be between 0 and 100.")
        _, _, _, apps_v1, _, _ = self._clients()
        cur = apps_v1.read_namespaced_deployment(dep_name, ns)
        before_replicas = int(cur.spec.replicas or 0)
        body = {"spec": {"replicas": int(replicas)}}
        kw = {"dry_run": "All"} if dry_run else {}
        updated = apps_v1.patch_namespaced_deployment_scale(dep_name, ns, body, **kw)
        return {
            "namespace": ns,
            "deployment": dep_name,
            "before_replicas": before_replicas,
            "desired_replicas": int(getattr(updated.spec, "replicas", replicas)),
            "dry_run": dry_run,
        }

    def restart_deployment(self, namespace: str, name: str, dry_run: bool = False) -> Dict[str, Any]:
        ns = validate_k8s_identifier(namespace, "namespace")
        dep_name = validate_k8s_identifier(name, "deployment")
        _, _, _, apps_v1, _, _ = self._clients()
        ts = datetime.now(timezone.utc).isoformat()
        body = {"spec": {"template": {"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": ts}}}}}
        kw = {"dry_run": "All"} if dry_run else {}
        apps_v1.patch_namespaced_deployment(dep_name, ns, body, **kw)
        return {"namespace": ns, "deployment": dep_name, "restarted_at": ts, "dry_run": dry_run}

    def rollout_status(self, namespace: str, name: str) -> Dict[str, Any]:
        ns = validate_k8s_identifier(namespace, "namespace")
        dep_name = validate_k8s_identifier(name, "deployment")
        _, _, _, apps_v1, _, _ = self._clients()
        d = apps_v1.read_namespaced_deployment(dep_name, ns)
        desired = int(d.spec.replicas or 0)
        updated = int(d.status.updated_replicas or 0)
        ready = int(d.status.ready_replicas or 0)
        available = int(d.status.available_replicas or 0)
        complete = desired == updated == ready == available
        return {
            "namespace": ns,
            "deployment": dep_name,
            "desired_replicas": desired,
            "updated_replicas": updated,
            "ready_replicas": ready,
            "available_replicas": available,
            "rollout_complete": complete,
        }

    def pod_logs(self, namespace: str, pod_name: str, tail_lines: int = 200) -> str:
        ns = validate_k8s_identifier(namespace, "namespace")
        pod = validate_k8s_identifier(pod_name, "pod")
        capped_lines = max(1, min(int(tail_lines), 1000))
        _, _, core_v1, _, _, _ = self._clients()
        raw = core_v1.read_namespaced_pod_log(pod, ns, tail_lines=capped_lines, _request_timeout=3.0)
        return (raw or "")[:262_144]

    def describe_resource(self, kind: str, namespace: str, name: str) -> Dict[str, Any]:
        ns = validate_k8s_identifier(namespace, "namespace")
        rname = validate_k8s_identifier(name, kind)
        k8s_client, _, core_v1, apps_v1, _, _ = self._clients()
        k_low = (kind or "pod").strip().lower()
        if k_low == "pod":
            obj = core_v1.read_namespaced_pod(rname, ns)
        elif k_low == "deployment":
            obj = apps_v1.read_namespaced_deployment(rname, ns)
        elif k_low == "service":
            obj = core_v1.read_namespaced_service(rname, ns)
        else:
            raise ValidationError(f"Unsupported resource kind '{kind}' for describe_resource.")
        return k8s_client.ApiClient().sanitize_for_serialization(obj)

    def delete_pod(self, namespace: str, pod_name: str, grace_period_seconds: int = 30, dry_run: bool = False) -> Dict[str, Any]:
        ns = validate_k8s_identifier(namespace, "namespace")
        pod = validate_k8s_identifier(pod_name, "pod")
        ensure_not_critical_system_workload(ns, pod)
        _, _, core_v1, _, _, _ = self._clients()
        kw = {"dry_run": "All"} if dry_run else {}
        core_v1.delete_namespaced_pod(pod, ns, grace_period_seconds=int(grace_period_seconds), **kw)
        return {"namespace": ns, "pod": pod, "deleted": not dry_run, "dry_run": dry_run, "grace_period_seconds": int(grace_period_seconds)}

    def set_node_schedulable(self, node_name: str, schedulable: bool, dry_run: bool = False) -> Dict[str, Any]:
        node = validate_k8s_identifier(node_name, "node")
        _, _, core_v1, _, _, _ = self._clients()
        cur = core_v1.read_node(node)
        was_schedulable = not bool(cur.spec.unschedulable)
        if not dry_run:
            core_v1.patch_node(node, {"spec": {"unschedulable": not schedulable}})
        return {
            "node_name": node,
            "was_schedulable": was_schedulable,
            "schedulable": schedulable,
            "dry_run": dry_run,
        }

    def drain_node(
        self,
        node_name: str,
        grace_period_seconds: int = 30,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Safely drain a node via PDB check + cordon + Eviction API.
        Never silently bypasses a PodDisruptionBudget or deletes critical system pods.
        """
        node = validate_k8s_identifier(node_name, "node")
        k8s_client, _, core_v1, _, policy_v1, _ = self._clients()

        all_nodes = core_v1.list_node(_request_timeout=3.0).items
        other_healthy = [
            n
            for n in all_nodes
            if n.metadata.name != node
            and not bool(n.spec.unschedulable)
            and any(c.type == "Ready" and c.status == "True" for c in (n.status.conditions or []))
        ]
        if not other_healthy:
            raise PreconditionError("Cannot drain the last healthy schedulable worker node.")

        target_node = core_v1.read_node(node)
        was_schedulable = not bool(target_node.spec.unschedulable)

        pods_on_node = core_v1.list_pod_for_all_namespaces(field_selector=f"spec.nodeName={node}").items
        evictable = []
        skipped_daemonset = []
        for p in pods_on_node:
            ns = p.metadata.namespace
            owners = [o.kind for o in (p.metadata.owner_references or [])]
            if "DaemonSet" in owners or ns in PROTECTED_SYSTEM_NAMESPACES:
                skipped_daemonset.append(f"{ns}/{p.metadata.name}")
                continue
            evictable.append(p)

        # Check all PodDisruptionBudgets cleanly BEFORE mutating node or evicting any pod
        pdbs = policy_v1.list_pod_disruption_budget_for_all_namespaces(_request_timeout=3.0).items
        for pdb in pdbs:
            pdb_ns = pdb.metadata.namespace
            match_labels = ((pdb.spec.selector.match_labels if pdb.spec.selector else None) or {})
            affected = [
                p
                for p in evictable
                if p.metadata.namespace == pdb_ns
                and all((p.metadata.labels or {}).get(k) == v for k, v in match_labels.items())
            ]
            if affected:
                allowed = int(getattr(pdb.status, "disruptions_allowed", 0) or 0)
                if allowed < 1:
                    raise PreconditionError(
                        f"PDB '{pdb_ns}/{pdb.metadata.name}' blocks drain on node '{node}' (disruptions_allowed={allowed})."
                    )

        if dry_run:
            return {
                "node_name": node,
                "dry_run": True,
                "would_evict": [f"{p.metadata.namespace}/{p.metadata.name}" for p in evictable],
                "skipped_system_or_daemonset": skipped_daemonset,
                "was_schedulable": was_schedulable,
            }

        # Step 1: Cordon node
        core_v1.patch_node(node, {"spec": {"unschedulable": True}})
        evicted: List[str] = []
        try:
            for p in evictable:
                eviction = k8s_client.V1Eviction(
                    metadata=k8s_client.V1ObjectMeta(name=p.metadata.name, namespace=p.metadata.namespace),
                    delete_options=k8s_client.V1DeleteOptions(grace_period_seconds=int(grace_period_seconds)),
                )
                core_v1.create_namespaced_pod_eviction(p.metadata.name, p.metadata.namespace, eviction)
                evicted.append(f"{p.metadata.namespace}/{p.metadata.name}")
        except Exception as exc:
            # Compensation: if eviction failed before completing, uncordon if it was originally schedulable
            if was_schedulable:
                try:
                    core_v1.patch_node(node, {"spec": {"unschedulable": False}})
                except Exception:
                    pass
            raise ExternalIntegrationError(f"Eviction aborted mid-drain on '{node}': {exc}") from exc

        return {
            "node_name": node,
            "was_schedulable": was_schedulable,
            "schedulable": False,
            "evicted_pods": evicted,
            "migrated_pods_count": len(evicted),
            "skipped_system_or_daemonset": skipped_daemonset,
        }
