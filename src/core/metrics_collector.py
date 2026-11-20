"""
PRJ-08: CloudForge-IaC - Prometheus Metrics Collector & Alert Engine
Generates Prometheus exposition format metrics, scrapes synthetic telemetry endpoints,
and evaluates PromQL alert rules for cluster observability.
"""

import time
import random
from typing import Dict, Any, List, Optional


class PrometheusMetricsCollector:
    """
    Prometheus metrics collector and PromQL alert evaluator.
    Exposes metrics for microservices, node resources, and HashiCorp Vault.
    """

    def __init__(self, scrape_interval: str = "15s"):
        self.scrape_interval = scrape_interval

    def generate_current_metrics(self) -> Dict[str, Any]:
        """Generate snapshot of current platform telemetry."""
        now = time.time()
        return {
            "timestamp": now,
            "node_metrics": [
                {"node": "worker-node-01", "cpu_util_pct": 62.4, "memory_util_pct": 71.0, "status": "Ready"},
                {"node": "worker-node-02", "cpu_util_pct": 74.8, "memory_util_pct": 82.5, "status": "Ready"},
                {"node": "worker-node-03", "cpu_util_pct": 58.1, "memory_util_pct": 68.3, "status": "Ready"}
            ],
            "workload_metrics": {
                "http_requests_total": 48210,
                "http_request_duration_seconds_p50": 0.045,
                "http_request_duration_seconds_p95": 0.180,
                "http_request_duration_seconds_p99": 0.320,
                "available_replicas": 6,
                "desired_replicas": 6
            },
            "vault_metrics": {
                "vault_secret_lease_count": 14,
                "vault_active_lease_min_ttl_seconds": 185,
                "vault_seal_status": "unsealed",
                "vault_ha_mode": "active"
            }
        }

    def format_prometheus_exposition(self) -> str:
        """Format metrics in official Prometheus plaintext exposition format."""
        snap = self.generate_current_metrics()
        lines = [
            "# HELP http_requests_total Total number of HTTP requests serviced",
            "# TYPE http_requests_total counter",
            f"http_requests_total{{job=\"cloudforge-microservices\",environment=\"production\"}} {snap['workload_metrics']['http_requests_total']}",
            "",
            "# HELP http_request_duration_seconds Latency percentiles in seconds",
            "# TYPE http_request_duration_seconds gauge",
            f"http_request_duration_seconds{{quantile=\"0.50\"}} {snap['workload_metrics']['http_request_duration_seconds_p50']}",
            f"http_request_duration_seconds{{quantile=\"0.95\"}} {snap['workload_metrics']['http_request_duration_seconds_p95']}",
            f"http_request_duration_seconds{{quantile=\"0.99\"}} {snap['workload_metrics']['http_request_duration_seconds_p99']}",
            "",
            "# HELP node_memory_utilization_ratio Ratio of used memory to total memory",
            "# TYPE node_memory_utilization_ratio gauge"
        ]

        for node in snap["node_metrics"]:
            lines.append(
                f"node_memory_utilization_ratio{{node=\"{node['node']}\"}} {round(node['memory_util_pct'] / 100.0, 3)}"
            )

        lines.extend([
            "",
            "# HELP vault_secret_lease_count Active dynamic secret leases",
            "# TYPE vault_secret_lease_count gauge",
            f"vault_secret_lease_count {snap['vault_metrics']['vault_secret_lease_count']}",
            f"vault_active_lease_min_ttl_seconds {snap['vault_metrics']['vault_active_lease_min_ttl_seconds']}"
        ])

        return "\n".join(lines)

    def evaluate_alert_rules(
        self,
        p99_latency_seconds: Optional[float] = None,
        node_memory_pct: Optional[float] = None,
        min_vault_ttl_seconds: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """Evaluate Prometheus alerting rules against active thresholds."""
        snap = self.generate_current_metrics()
        p99 = p99_latency_seconds if p99_latency_seconds is not None else snap["workload_metrics"]["http_request_duration_seconds_p99"]
        mem = node_memory_pct if node_memory_pct is not None else max(n["memory_util_pct"] for n in snap["node_metrics"])
        v_ttl = min_vault_ttl_seconds if min_vault_ttl_seconds is not None else snap["vault_metrics"]["vault_active_lease_min_ttl_seconds"]

        active_alerts = []

        # Rule 1: ServiceLatencyHigh (p99 > 0.450s)
        if p99 > 0.450:
            active_alerts.append({
                "alert": "ServiceLatencyHigh",
                "severity": "warning",
                "current_value": f"{round(p99 * 1000, 1)}ms",
                "threshold": "> 450ms",
                "summary": "p99 HTTP latency exceeded threshold"
            })

        # Rule 2: NodeOOMRisk (memory > 88%)
        if mem > 88.0:
            active_alerts.append({
                "alert": "NodeOOMRisk",
                "severity": "critical",
                "current_value": f"{mem}%",
                "threshold": "> 88%",
                "summary": "Node memory pressure exceeds safety buffer; eviction imminent"
            })

        # Rule 3: VaultLeaseNearExpiry (ttl < 45s)
        if v_ttl < 45:
            active_alerts.append({
                "alert": "VaultLeaseNearExpiry",
                "severity": "critical",
                "current_value": f"{v_ttl}s",
                "threshold": "< 45s",
                "summary": "Dynamic secret lease nearing expiration without renewal"
            })

        return active_alerts
