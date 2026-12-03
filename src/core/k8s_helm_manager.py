"""
PRJ-08: CloudForge-IaC - Kubernetes & Helm Workload Manager
Renders Helm chart templates, manages Kubernetes resource contracts,
and simulates Horizontal Pod Autoscaling (HPA) and node resource pressure.
"""

import math
import os
import yaml
from typing import Dict, Any, List, Optional


class KubernetesHelmManager:
    """
    Kubernetes workload manager and Helm template engine.
    Orchestrates deployments, autoscaling policies, and node pressure handling.
    """

    def __init__(self, helm_dir: Optional[str] = None):
        if helm_dir is None:
            curr_dir = os.path.dirname(os.path.abspath(__file__))
            helm_dir = os.path.join(curr_dir, "..", "..", "helm", "enterprise-platform")
        self.helm_dir = os.path.abspath(helm_dir)

    @staticmethod
    def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        merged = dict(base)
        for k, v in (override or {}).items():
            if isinstance(v, dict) and isinstance(merged.get(k), dict):
                merged[k] = KubernetesHelmManager._deep_merge(merged[k], v)
            else:
                merged[k] = v
        return merged

    def load_helm_values(self, environment: str = "local") -> Dict[str, Any]:
        """Load values.yaml and deep-merge environment-specific overrides."""
        base_path = os.path.join(self.helm_dir, "values.yaml")
        with open(base_path, "r", encoding="utf-8") as f:
            base_values = yaml.safe_load(f) or {}

        if environment and environment != "local":
            override_path = os.path.join(self.helm_dir, f"values-{environment}.yaml")
            if os.path.exists(override_path):
                with open(override_path, "r", encoding="utf-8") as f:
                    override_values = yaml.safe_load(f) or {}
                return self._deep_merge(base_values, override_values)
        return base_values

    def render_templates_yaml(self, environment: str = "local", release_name: str = "cloudforge") -> Dict[str, str]:
        """Render Helm chart templates with merged values for inspection."""
        values = self.load_helm_values(environment=environment)
        templates_dir = os.path.join(self.helm_dir, "templates")
        rendered: Dict[str, str] = {}
        if not os.path.exists(templates_dir):
            return rendered

        rep = values.get("replicaCount", 3)
        img = f"{values.get('image', {}).get('repository', 'cloudforge/core-api')}:{values.get('image', {}).get('tag', 'v2.4.0')}"
        svc = values.get("service", {})
        hpa = values.get("autoscaling", {})
        vault_inj = values.get("vault", {}).get("injector", {})
        prom = values.get("prometheus", {}).get("metrics", {})

        for fname in sorted(os.listdir(templates_dir)):
            fpath = os.path.join(templates_dir, fname)
            if not os.path.isfile(fpath):
                continue
            with open(fpath, "r", encoding="utf-8") as f:
                raw = f.read()
            text = (
                raw.replace("{{ .Release.Name }}", release_name)
                .replace("{{ .Values.replicaCount }}", str(rep))
                .replace("{{ .Values.image.repository }}", str(values.get("image", {}).get("repository", "cloudforge/core-api")))
                .replace("{{ .Values.image.tag }}", str(values.get("image", {}).get("tag", "v2.4.0")))
                .replace("{{ .Values.image.pullPolicy }}", str(values.get("image", {}).get("pullPolicy", "IfNotPresent")))
                .replace("{{ .Values.service.type }}", str(svc.get("type", "ClusterIP")))
                .replace("{{ .Values.service.port }}", str(svc.get("port", 8080)))
                .replace("{{ .Values.service.targetPort }}", str(svc.get("targetPort", 8080)))
                .replace("{{ .Values.autoscaling.minReplicas }}", str(hpa.get("minReplicas", 3)))
                .replace("{{ .Values.autoscaling.maxReplicas }}", str(hpa.get("maxReplicas", 15)))
                .replace("{{ .Values.autoscaling.targetCPUUtilizationPercentage }}", str(hpa.get("targetCPUUtilizationPercentage", 70)))
                .replace("{{ .Values.autoscaling.targetMemoryUtilizationPercentage }}", str(hpa.get("targetMemoryUtilizationPercentage", 80)))
                .replace("{{ .Values.vault.injector.enabled }}", str(vault_inj.get("enabled", True)).lower())
                .replace("{{ .Values.vault.injector.role }}", str(vault_inj.get("role", "platform-app-role")))
                .replace("{{ .Values.vault.injector.secretPath }}", str(vault_inj.get("secretPath", "secret/data/database/credentials")))
                .replace("{{ .Values.prometheus.metrics.enabled }}", str(prom.get("enabled", True)).lower())
                .replace("{{ .Values.prometheus.metrics.path }}", str(prom.get("path", "/metrics")))
                .replace("{{ .Values.prometheus.metrics.port }}", str(prom.get("port", 8080)))
            )
            rendered[fname] = text
        return rendered

    def render_manifest_summary(self, environment: str = "local") -> Dict[str, Any]:
        """Summarize rendered Kubernetes resources for the platform release."""
        values = self.load_helm_values(environment=environment)
        templates_dir = os.path.join(self.helm_dir, "templates")

        template_files = []
        if os.path.exists(templates_dir):
            template_files = sorted(os.listdir(templates_dir))

        return {
            "chart_name": "enterprise-platform",
            "environment": environment,
            "replica_count": values.get("replicaCount", 3),
            "image": f"{values.get('image', {}).get('repository', 'cloudforge/core-api')}:{values.get('image', {}).get('tag', 'v2.4.0')}",
            "hpa_enabled": values.get("autoscaling", {}).get("enabled", True),
            "vault_injection_enabled": values.get("vault", {}).get("injector", {}).get("enabled", True),
            "rendered_templates": template_files
        }

    def compute_hpa_scaling(
        self,
        current_replicas: int,
        current_cpu_utilization: float,
        target_cpu_utilization: float = 70.0,
        min_replicas: int = 3,
        max_replicas: int = 20
    ) -> Dict[str, Any]:
        """
        Calculates Horizontal Pod Autoscaler desired replicas based on standard K8s formula:
        DesiredReplicas = ceil(CurrentReplicas * (CurrentMetricValue / TargetMetricValue))
        Clamped between minReplicas and maxReplicas.
        """
        if target_cpu_utilization <= 0:
            target_cpu_utilization = 70.0

        ratio = current_cpu_utilization / target_cpu_utilization
        raw_desired = math.ceil(current_replicas * ratio)
        desired_replicas = max(min_replicas, min(max_replicas, raw_desired))

        scale_action = "STABLE"
        if desired_replicas > current_replicas:
            scale_action = f"SCALE_UP (+{desired_replicas - current_replicas} pods)"
        elif desired_replicas < current_replicas:
            scale_action = f"SCALE_DOWN (-{current_replicas - desired_replicas} pods)"

        return {
            "current_replicas": current_replicas,
            "current_cpu_pct": current_cpu_utilization,
            "target_cpu_pct": target_cpu_utilization,
            "calculated_ratio": round(ratio, 3),
            "desired_replicas": desired_replicas,
            "min_replicas": min_replicas,
            "max_replicas": max_replicas,
            "scale_action": scale_action
        }

    def simulate_node_pressure_and_eviction(
        self,
        node_name: str = "worker-node-02",
        memory_usage_pct: float = 94.0
    ) -> Dict[str, Any]:
        """
        Simulate node resource pressure (OOM / DiskPressure) and verify
        graceful pod eviction and rescheduling onto available healthy nodes.
        """
        is_pressured = memory_usage_pct >= 90.0
        eviction_triggered = is_pressured

        evicted_pods = []
        if eviction_triggered:
            evicted_pods = [
                {"pod_name": f"{node_name}-app-pod-7b2", "priority": "normal", "rescheduled_to": "worker-node-01"},
                {"pod_name": f"{node_name}-batch-task-91a", "priority": "best-effort", "rescheduled_to": "worker-node-03"}
            ]

        return {
            "node_name": node_name,
            "memory_usage_pct": memory_usage_pct,
            "condition": "MemoryPressure" if is_pressured else "Normal",
            "eviction_triggered": eviction_triggered,
            "evicted_pods_count": len(evicted_pods),
            "evicted_pods": evicted_pods,
            "node_schedulable": not is_pressured,
            "remediation": "Tainted node 'node.kubernetes.io/memory-pressure:NoSchedule'; evacuated non-critical workloads."
        }
