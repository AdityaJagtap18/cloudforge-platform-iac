"""
PRJ-08: CloudForge-IaC - Platform Orchestration Service
Coordinates Terraform provisioning, Kubernetes workload lifecycle,
Vault dynamic credential leasing, Prometheus observability, and chaos engineering.
"""

from typing import Dict, Any, Optional
from src.core.terraform_engine import TerraformEngine
from src.core.k8s_helm_manager import KubernetesHelmManager
from src.core.vault_lease_engine import VaultDynamicLeaseEngine
from src.core.metrics_collector import PrometheusMetricsCollector
from src.core.system_designer import EnterprisePlatformSystemDesigner


class CloudForgePlatformService:
    """
    Unified enterprise platform service coordinating infrastructure,
    secrets, telemetry, and system resilience.
    """

    def __init__(self, environment: str = "local"):
        self.environment = environment
        self.tf_engine = TerraformEngine()
        self.k8s_manager = KubernetesHelmManager()
        self.vault_engine = VaultDynamicLeaseEngine(default_ttl_seconds=300)
        self.metrics_collector = PrometheusMetricsCollector()
        self.system_designer = EnterprisePlatformSystemDesigner()

    def deploy_full_platform(self, node_count: int = 3) -> Dict[str, Any]:
        """Execute single-command platform deployment."""
        tf_result = self.tf_engine.apply_infrastructure(environment=self.environment, node_count=node_count)
        manifest_summary = self.k8s_manager.render_manifest_summary(environment=self.environment)
        sample_secret = self.vault_engine.issue_dynamic_db_credentials(role_name="readonly")
        telemetry = self.metrics_collector.generate_current_metrics()

        return {
            "environment": self.environment,
            "terraform": tf_result,
            "kubernetes_helm": manifest_summary,
            "initial_vault_lease": sample_secret,
            "telemetry_snapshot": telemetry,
            "status": "PLATFORM_OPERATIONAL"
        }

    def issue_database_credential(self, role: str = "readonly") -> Dict[str, Any]:
        """Issue dynamic short-lived database credentials via Vault."""
        return self.vault_engine.issue_dynamic_db_credentials(role_name=role)

    def trigger_chaos_test(self, scenario: str = "az_outage") -> Dict[str, Any]:
        """Trigger simulated infrastructure disaster recovery test."""
        return self.system_designer.simulate_chaos_scenario(scenario_type=scenario)

    def evaluate_platform_health(self) -> Dict[str, Any]:
        """Evaluate observability metrics, alerts, and configuration drift."""
        drift = self.tf_engine.check_drift()
        alerts = self.metrics_collector.evaluate_alert_rules()
        lease_metrics = self.vault_engine.get_lease_metrics()

        return {
            "drift_status": drift,
            "active_alerts_count": len(alerts),
            "active_alerts": alerts,
            "vault_lease_metrics": lease_metrics,
            "healthy": len(alerts) == 0 and not drift["drift_detected"]
        }
