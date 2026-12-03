import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.integrations.base import AdapterHealthStatus, HealthCheckResult, OperationResult
from src.integrations.prometheus.models import PrometheusQueryResult
from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import ExternalIntegrationError, PreconditionError


def _make_svc(tmp_path):
    svc = CloudForgePlatformService(
        environment="local",
        db_path=str(tmp_path / "cloudforge.db"),
        data_dir=str(tmp_path / "data"),
    )
    tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]
    return svc, tok


def _set_mode(svc: CloudForgePlatformService, tok: str, subsystem: str, mode: str):
    svc.update_config(tok, f"adapter_mode_{subsystem}", mode)


def test_phase3_terraform_helm_k8s_ui_methods_delegate_in_live_mode(tmp_path):
    svc, tok = _make_svc(tmp_path)
    _set_mode(svc, tok, "terraform", "live")
    _set_mode(svc, tok, "k8s_helm", "live")

    tf_adapter = svc.integration_registry.get("terraform")
    tf_calls = []

    def fake_tf_exec(req):
        tf_calls.append(req.operation)
        if req.operation == "validate":
            return OperationResult("terraform", "validate", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"hcl_syntax_valid": True, "file_count": 3})
        if req.operation == "plan":
            return OperationResult("terraform", "plan", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"plan_id": "plan-live-1", "resource_count": 9})
        if req.operation == "apply":
            return OperationResult("terraform", "apply", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"serial": 1, "applied_resources": 9})
        if req.operation == "drift_detect":
            return OperationResult("terraform", "drift_detect", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"drift_detected": False, "drifted_resources": []})
        raise AssertionError(f"Unexpected tf op {req.operation}")

    tf_adapter.execute_operation = fake_tf_exec

    v = svc.validate_terraform(tok, "local")
    assert v["provenance"] == "LIVE_MEASURED"
    assert v["data"]["hcl_syntax_valid"] is True

    p = svc.plan_terraform(tok, "local", node_count=3)
    assert p["data"]["plan_id"] == "plan-live-1"
    a = svc.apply_terraform(tok, "plan-live-1", confirm=True)
    assert a["data"]["serial"] == 1
    d = svc.check_drift(tok, "local")
    assert d["data"]["drift_detected"] is False
    assert tf_calls == ["validate", "plan", "apply", "drift_detect"]

    helm_adapter = svc.integration_registry.get("helm")
    helm_calls = []

    def fake_helm_exec(req):
        helm_calls.append(req.operation)
        if req.operation == "rendered_manifests":
            return OperationResult("helm", "rendered_manifests", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"manifests": {"deployment.yaml": "kind: Deployment"}})
        if req.operation in {"upgrade", "install"}:
            return OperationResult("helm", req.operation, "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"release_name": "cloudforge", "revision": 2, "status": "deployed"})
        if req.operation == "release_list":
            return OperationResult("helm", "release_list", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"releases": [{"name": "cloudforge", "revision": 2, "status": "deployed"}]})
        raise AssertionError(f"Unexpected helm op {req.operation}")

    helm_adapter.execute_operation = fake_helm_exec

    k8s_adapter = svc.integration_registry.get("kubernetes")
    k8s_calls = []

    def fake_k8s_exec(req):
        k8s_calls.append(req.operation)
        if req.operation == "cluster_info":
            return OperationResult("kubernetes", "cluster_info", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"status": "LIVE", "version": "v1.31.1"})
        if req.operation == "list_nodes":
            return OperationResult("kubernetes", "list_nodes", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"nodes": [{"node": "live-node-1", "condition": "Ready", "schedulable": True}]})
        if req.operation == "list_deployments":
            return OperationResult("kubernetes", "list_deployments", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"deployments": [{"name": "cloudforge-app", "namespace": "cloudforge-local", "desired_replicas": 3, "ready_replicas": 3}]})
        if req.operation == "list_pods":
            return OperationResult("kubernetes", "list_pods", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"pods": [{"name": "cloudforge-app-live-1", "node_name": "live-node-1", "phase": "Running"}]})
        if req.operation == "list_events":
            return OperationResult("kubernetes", "list_events", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"namespace": "cloudforge-local", "events": [{"reason": "Scheduled", "message": "Assigned to live-node-1"}]})
        if req.operation == "cordon_node":
            return OperationResult("kubernetes", "cordon_node", "SUCCEEDED", "LIVE", "LIVE_MEASURED", {"node": "live-node-1", "schedulable": False})
        raise AssertionError(f"Unexpected k8s op {req.operation}")

    k8s_adapter.execute_operation = fake_k8s_exec

    k_stat = svc.get_k8s_cluster_status(tok, "local")
    assert k_stat["provenance"] == "LIVE_MEASURED"
    assert k_stat["data"]["status"] == "HEALTHY"
    assert k_stat["data"]["cluster_version"] == "v1.31.1"
    tpl = svc.render_helm_manifests(tok, "local", "cloudforge")
    assert "deployment.yaml" in tpl["data"]["templates"]
    dep = svc.deploy_helm_release(tok, "local", "cloudforge", replica_override=3)
    assert dep["data"]["revision"] == 2
    wk = svc.list_k8s_workloads(tok, "local")
    assert wk["provenance"] == "LIVE_MEASURED"
    assert wk["data"]["pods"][0]["pod_name"] == "cloudforge-app-live-1"
    ev = svc.get_cluster_events(tok, "local")
    assert ev["provenance"] == "LIVE_MEASURED"
    assert ev["data"]["events"][0]["reason"] == "Scheduled"
    cord = svc.manage_node_scheduling(tok, "local", "live-node-1", "cordon", confirm=True)
    assert cord["data"]["schedulable"] is False
    rec = svc.reconcile_drift(tok, "local")
    assert rec["provenance"] == "LIVE_MEASURED"
    assert rec["data"]["reconciled"] is True
    assert helm_calls == ["rendered_manifests", "upgrade", "release_list"]
    assert k8s_calls == ["cluster_info", "list_nodes", "list_nodes", "list_deployments", "list_pods", "list_events", "cordon_node"]


def test_phase3_evaluate_node_pressure_uses_real_deployed_pods(tmp_path):
    svc, tok = _make_svc(tmp_path)
    p = svc.plan_terraform(tok, "local", node_count=2)["data"]
    svc.apply_terraform(tok, p["plan_id"], confirm=True)
    svc.deploy_helm_release(tok, "local", release_name="billing", replica_override=2)

    wk = svc.list_k8s_workloads(tok, "local")["data"]
    target_node = wk["pods"][0]["node"]
    res = svc.evaluate_node_pressure(tok, "local", target_node, memory_usage_pct=93.5, dry_run=True)["data"]
    assert res["eviction_triggered"] is True
    evicted_names = [ep["pod"] for ep in res["evicted_pods"]]
    assert any(name.startswith("billing-app-") for name in evicted_names)
    assert "app-pod-7b2" not in evicted_names


def test_phase3_telemetry_alerts_topology_and_full_deploy_live_paths(tmp_path):
    svc, tok = _make_svc(tmp_path)
    _set_mode(svc, tok, "prometheus", "live")
    _set_mode(svc, tok, "vault", "live")
    svc.update_config(tok, "alertmanager_url", "http://alertmanager.local:9093")

    prom = svc.integration_registry.get("prometheus")
    am = svc.integration_registry.get("alertmanager")
    vault = svc.integration_registry.get("vault")

    # 1. Prometheus unavailable -> get_telemetry_snapshot must raise, NEVER fabricate LIVE metrics
    prom.client.check_health = MagicMock(side_effect=RuntimeError("connection refused"))
    with pytest.raises(ExternalIntegrationError):
        svc.get_telemetry_snapshot(tok, "local")

    # 2. Vault unavailable -> topology secrets_engine == UNAVAILABLE and run_full_deployment aborts cleanly releasing lock
    vault.executor.read_health = MagicMock(side_effect=RuntimeError("vault unreachable"))
    topo_down = svc.get_topology_health(tok, "local")["data"]
    assert topo_down["tiers_health"]["secrets_engine"] == "UNAVAILABLE"

    with pytest.raises(ExternalIntegrationError):
        svc.run_full_deployment(tok, "local", node_count=3, confirm=True)

    # Confirm lock deploy:local was released cleanly despite failure
    with svc.store.connect() as conn:
        active_locks = conn.execute("SELECT COUNT(*) AS c FROM operation_locks WHERE lock_key = 'deploy:local'").fetchone()["c"]
    assert active_locks == 0

    # 3. Vault healthy -> topology & get_vault_status show HEALTHY/LIVE and full deployment succeeds
    vault.executor.read_health = MagicMock(return_value={"initialized": True, "sealed": False, "status_code": 200, "version": "1.17.2"})
    vault.executor.list_secrets_engines = MagicMock(return_value=["secret/", "transit/", "database/"])
    v_stat = svc.get_vault_status(tok)
    assert v_stat["provenance"] == "LIVE_MEASURED"
    assert v_stat["data"]["reachable"] is True
    assert "transit/" in v_stat["data"]["mounts"]
    topo_up = svc.get_topology_health(tok, "local")["data"]
    assert topo_up["tiers_health"]["secrets_engine"] == "HEALTHY"

    full = svc.run_full_deployment(tok, "local", node_count=3, confirm=True)["data"]
    assert full["status"] == "OPERATIONAL"
    assert full["vault"]["adapter_status"] == AdapterHealthStatus.LIVE.value

    # 4. Prometheus live telemetry + sync_alerts + Alertmanager acknowledge/silence separation
    prom.client.check_health = MagicMock(return_value=1.2)
    def fake_prom_q(url, expr, eval_time=None):
        if "node_memory_utilization_ratio" in expr:
            return PrometheusQueryResult(expr, "vector", [{"metric": {"node": "worker-1"}, "value": [100, "0.91"]}], 2.0)
        if "http_requests_total" in expr:
            return PrometheusQueryResult(expr, "vector", [{"metric": {}, "value": [100, "420"]}], 1.5)
        return PrometheusQueryResult(expr, "vector", [{"metric": {}, "value": [100, "2"]}], 1.1)

    prom.client.instant_query = fake_prom_q
    prom.client.range_query = MagicMock(
        return_value=PrometheusQueryResult("q", "matrix", [{"metric": {}, "values": [[1700000000, "0.24"]]}], 1.5)
    )
    snap = svc.get_telemetry_snapshot(tok, "local")
    assert snap["provenance"] == "LIVE_MEASURED"
    assert snap["data"]["workload_metrics"]["http_requests_total"] == 420
    assert snap["data"]["node_metrics"][0]["node"] == "worker-1"
    assert snap["data"]["node_metrics"][0]["mem_pct"] == 91.0

    graf = svc.get_grafana_panel_data(tok, "local")
    assert graf["provenance"] == "LIVE_MEASURED"
    assert {"cluster_cpu_pct", "p99_latency_ms", "node_memory_pct", "available_replicas", "active_vault_leases"} <= set(
        graf["data"]["samples"][0].keys()
    )

    prom.client.list_alerts = MagicMock(
        return_value=[{"labels": {"alertname": "NodeOOMRisk", "severity": "critical"}, "state": "firing", "value": "0.91"}]
    )
    am.client.list_alerts = MagicMock(return_value=[])
    am.client.create_silence = MagicMock(return_value="sil-live-999")
    am.client.delete_silence = MagicMock(return_value=True)

    synced = svc.sync_alerts(tok, "local")
    assert synced["provenance"] == "LIVE_MEASURED"
    oom = next(a for a in synced["data"]["alerts"] if a["alert_name"] == "NodeOOMRisk")
    assert oom["source_state"] == "FIRING"

    sil = svc.acknowledge_or_silence_alert(tok, oom["id"], "silence", ack_note="Investigating", silence_minutes=15)
    assert sil["silence_id"] == "sil-live-999"
    assert sil["source_state"] == "FIRING"
    am.client.create_silence.assert_called_once()
