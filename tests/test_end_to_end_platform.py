"""
End-to-end integration tests for CloudForgePlatformService.
"""

import pytest
from src.services.platform_service import CloudForgePlatformService


@pytest.fixture
def platform_service():
    return CloudForgePlatformService(environment="local")


def test_deploy_full_platform(platform_service):
    res = platform_service.deploy_full_platform(node_count=3)
    assert res["status"] == "PLATFORM_OPERATIONAL"
    assert res["terraform"]["resources_applied_count"] >= 6
    assert res["kubernetes_helm"]["hpa_enabled"] is True
    assert "lease_id" in res["initial_vault_lease"]
    assert "node_metrics" in res["telemetry_snapshot"]


def test_issue_database_credential(platform_service):
    cred = platform_service.issue_database_credential(role="reporting")
    assert cred["renewable"] is True
    assert cred["benchmark_met"] is True


def test_trigger_chaos_test(platform_service):
    chaos = platform_service.trigger_chaos_test("az_outage")
    assert chaos["status"] == "RECOVERED_HEALTHY"
    assert chaos["recovery_time_seconds"] < 30.0


def test_evaluate_platform_health(platform_service):
    health = platform_service.evaluate_platform_health()
    assert "drift_status" in health
    assert "active_alerts" in health
    assert health["vault_lease_metrics"]["zero_hardcoded_secrets"] is True
