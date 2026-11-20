"""
Unit tests for TerraformEngine.
"""

import pytest
from src.core.terraform_engine import TerraformEngine


@pytest.fixture
def tf_engine():
    return TerraformEngine()


def test_parse_manifests(tf_engine):
    res = tf_engine.parse_manifests()
    assert res["hcl_syntax_valid"] is True
    assert "kubernetes" in res["providers_configured"]
    assert "vault" in res["providers_configured"]
    assert "helm" in res["providers_configured"]
    assert "kubernetes_cluster" in res["modules_configured"]
    assert "monitoring" in res["modules_configured"]


def test_generate_plan(tf_engine):
    plan = tf_engine.generate_plan(environment="local", node_count=3)
    assert plan["total_resources_to_add"] >= 6
    assert plan["environment"] == "local"
    assert "< 5 minutes" in plan["sla_compliance"]
    addresses = [r["address"] for r in plan["planned_resources"]]
    assert any("vault" in a for a in addresses)
    assert any("monitoring" in a for a in addresses)


def test_apply_infrastructure(tf_engine):
    apply_res = tf_engine.apply_infrastructure(environment="local", node_count=3)
    assert apply_res["status"] == "SUCCESS"
    assert apply_res["resources_applied_count"] >= 6
    assert apply_res["apply_duration_seconds"] < 300.0  # < 5 minutes SLA
    assert apply_res["benchmark_met"] is True
    assert "https://" in apply_res["cluster_endpoint"]


def test_check_drift(tf_engine):
    no_drift = tf_engine.check_drift(simulated_drift=False)
    assert no_drift["drift_detected"] is False

    with_drift = tf_engine.check_drift(simulated_drift=True)
    assert with_drift["drift_detected"] is True
    assert len(with_drift["drifted_resources"]) > 0
