"""
Unit tests for PrometheusMetricsCollector.
"""

import pytest
from src.core.metrics_collector import PrometheusMetricsCollector


@pytest.fixture
def collector():
    return PrometheusMetricsCollector()


def test_generate_current_metrics(collector):
    metrics = collector.generate_current_metrics()
    assert "node_metrics" in metrics
    assert len(metrics["node_metrics"]) >= 3
    assert "workload_metrics" in metrics
    assert "vault_metrics" in metrics
    assert metrics["workload_metrics"]["http_requests_total"] > 0


def test_format_prometheus_exposition(collector):
    text = collector.format_prometheus_exposition()
    assert "# HELP http_requests_total" in text
    assert "# TYPE http_requests_total counter" in text
    assert "node_memory_utilization_ratio" in text
    assert "vault_secret_lease_count" in text


def test_evaluate_alert_rules_normal(collector):
    # Under healthy thresholds
    alerts = collector.evaluate_alert_rules(
        p99_latency_seconds=0.120,
        node_memory_pct=65.0,
        min_vault_ttl_seconds=120
    )
    assert len(alerts) == 0


def test_evaluate_alert_rules_critical(collector):
    # Triggering high latency, memory pressure, and vault lease expiry
    alerts = collector.evaluate_alert_rules(
        p99_latency_seconds=0.520,
        node_memory_pct=92.5,
        min_vault_ttl_seconds=30
    )
    assert len(alerts) == 3
    alert_names = [a["alert"] for a in alerts]
    assert "ServiceLatencyHigh" in alert_names
    assert "NodeOOMRisk" in alert_names
    assert "VaultLeaseNearExpiry" in alert_names
