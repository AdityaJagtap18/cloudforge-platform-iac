"""
Unit tests for KubernetesHelmManager.
"""

import pytest
from src.core.k8s_helm_manager import KubernetesHelmManager


@pytest.fixture
def k8s_manager():
    return KubernetesHelmManager()


def test_load_helm_values(k8s_manager):
    local_vals = k8s_manager.load_helm_values(environment="local")
    assert local_vals["replicaCount"] == 3
    assert local_vals["autoscaling"]["enabled"] is True

    prod_vals = k8s_manager.load_helm_values(environment="production")
    assert prod_vals["replicaCount"] == 6
    assert prod_vals["nodeAffinity"]["enabled"] is True


def test_render_manifest_summary(k8s_manager):
    summary = k8s_manager.render_manifest_summary(environment="production")
    assert summary["chart_name"] == "enterprise-platform"
    assert summary["replica_count"] == 6
    assert "deployment.yaml" in summary["rendered_templates"]
    assert "hpa.yaml" in summary["rendered_templates"]
    assert "vault-agent-injector.yaml" in summary["rendered_templates"]
    assert "prometheus-rules.yaml" in summary["rendered_templates"]


def test_compute_hpa_scaling(k8s_manager):
    # Case 1: Normal load (CPU 70% with target 70%) -> Stable
    res1 = k8s_manager.compute_hpa_scaling(current_replicas=3, current_cpu_utilization=70.0)
    assert res1["desired_replicas"] == 3
    assert res1["scale_action"] == "STABLE"

    # Case 2: High load (CPU 95% with target 70%) -> Scale Up
    res2 = k8s_manager.compute_hpa_scaling(current_replicas=3, current_cpu_utilization=95.0)
    assert res2["desired_replicas"] > 3
    assert "SCALE_UP" in res2["scale_action"]

    # Case 3: Low load (CPU 20% with target 70%) -> Scale Down
    res3 = k8s_manager.compute_hpa_scaling(current_replicas=6, current_cpu_utilization=20.0, min_replicas=3)
    assert res3["desired_replicas"] == 3
    assert "SCALE_DOWN" in res3["scale_action"]


def test_simulate_node_pressure_and_eviction(k8s_manager):
    # Under pressure
    pressured = k8s_manager.simulate_node_pressure_and_eviction(node_name="worker-02", memory_usage_pct=94.0)
    assert pressured["condition"] == "MemoryPressure"
    assert pressured["eviction_triggered"] is True
    assert pressured["evicted_pods_count"] > 0
    assert pressured["node_schedulable"] is False

    # Normal
    normal = k8s_manager.simulate_node_pressure_and_eviction(node_name="worker-01", memory_usage_pct=65.0)
    assert normal["condition"] == "Normal"
    assert normal["eviction_triggered"] is False
    assert normal["node_schedulable"] is True
