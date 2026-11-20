"""
Unit tests for PlatformBenchmarkService.
"""

import pytest
from src.services.benchmark_service import PlatformBenchmarkService


@pytest.fixture
def bench_service():
    return PlatformBenchmarkService()


def test_run_comprehensive_benchmark(bench_service):
    bench = bench_service.run_comprehensive_benchmark()
    assert bench["all_benchmarks_passed"] is True

    # Terraform SLA
    assert bench["terraform_apply"]["passed"] is True
    assert bench["terraform_apply"]["measured_duration_seconds"] < 300.0

    # Vault Secret Lease SLA
    assert bench["vault_secret_lease"]["passed"] is True
    assert bench["vault_secret_lease"]["measured_duration_seconds"] < 10.0

    # Chaos Failover SLA
    assert bench["chaos_failover_recovery"]["passed"] is True
    assert bench["chaos_failover_recovery"]["rpo_achieved"] == "0 (Synchronous replication)"

    # Separation of verified vs hypothetical claims
    assert "HYPOTHETICAL" in bench["hypothetical_business_claim"]["classification"]
