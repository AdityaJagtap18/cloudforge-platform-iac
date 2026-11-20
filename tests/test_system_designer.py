"""
Unit tests for EnterprisePlatformSystemDesigner.
"""

import pytest
from src.core.system_designer import EnterprisePlatformSystemDesigner


@pytest.fixture
def designer():
    return EnterprisePlatformSystemDesigner(region="us-east-1")


def test_get_topology_specification(designer):
    spec = designer.get_topology_specification()
    assert spec["region"] == "us-east-1"
    assert len(spec["availability_zones"]) == 3
    assert "ingress_tier" in spec["architecture_tiers"]
    assert "secrets_engine" in spec["architecture_tiers"]
    assert "database_tier" in spec["architecture_tiers"]
    assert spec["architecture_tiers"]["database_tier"]["rpo_seconds"] == 0


def test_simulate_az_outage(designer):
    chaos = designer.simulate_chaos_scenario("az_outage")
    assert chaos["scenario"] == "Availability Zone Outage"
    assert chaos["recovery_time_seconds"] < 30.0  # RTO < 30s SLA
    assert chaos["data_loss_records"] == 0
    assert chaos["status"] == "RECOVERED_HEALTHY"


def test_simulate_vault_leader_crash(designer):
    chaos = designer.simulate_chaos_scenario("vault_leader_crash")
    assert chaos["scenario"] == "Vault Active Leader Crash"
    assert chaos["election_time_seconds"] < 3.0  # Raft election < 3s SLA
    assert chaos["status"] == "LEADER_ELECTED"


def test_simulate_node_oom_kill(designer):
    chaos = designer.simulate_chaos_scenario("node_oom_kill")
    assert chaos["scenario"] == "Worker Node OOM Exhaustion"
    assert chaos["evicted_pods"] > 0
    assert chaos["pod_reschedule_latency_seconds"] < 15.0
    assert chaos["status"] == "WORKLOAD_STABILIZED"
