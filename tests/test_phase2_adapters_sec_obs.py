import json
import os
import sys
from types import SimpleNamespace

import hvac
from hvac import exceptions as hvac_exc
import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.integrations.alertmanager import AlertmanagerAdapter
from src.integrations.base import AdapterHealthStatus, OperationRequest
from src.integrations.prometheus import PrometheusAdapter
from src.integrations.registry import IntegrationRegistry
from src.integrations.vault import VaultAdapter
from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import AuthorizationError, ExternalIntegrationError, ValidationError


def _setup(tmp_path):
    svc = CloudForgePlatformService(
        environment="local",
        db_path=str(tmp_path / "cloudforge.db"),
        data_dir=str(tmp_path / "data"),
    )
    admin_tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]
    sec_tok = svc.auth.login("secop", "CloudForgeSecOp#2026")["session_token"]
    dev_tok = svc.auth.login("developer", "CloudForgeDev#2026")["session_token"]
    obs_tok = svc.auth.login("observer", "CloudForgeObs#2026")["session_token"]
    return (
        svc,
        svc.auth.resolve_actor(admin_tok),
        svc.auth.resolve_actor(sec_tok),
        svc.auth.resolve_actor(dev_tok),
        svc.auth.resolve_actor(obs_tok),
        sec_tok,
        admin_tok,
    )


def test_vault_adapter_k8s_auth_kv_zero_secret_audit_and_sealed_handling(tmp_path, monkeypatch):
    svc, admin, secop, dev, obs, sec_tok, _ = _setup(tmp_path)
    jwt_file = tmp_path / "k8s_jwt"
    jwt_file.write_text("eyJhbGciOiJSUzI1NiJ9.secret-k8s-jwt", encoding="utf-8")
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    monkeypatch.setenv("VAULT_AUTH_METHOD", "kubernetes")
    monkeypatch.setenv("VAULT_K8S_ROLE", "platform-app-role")
    monkeypatch.setenv("VAULT_K8S_TOKEN_PATH", str(jwt_file))

    from src.utils.config import ConfigService

    settings = ConfigService(auto_load=False).load_settings()
    mode = {"v": "live"}
    vault = VaultAdapter(
        svc.store,
        svc.job_service,
        mode_fn=lambda: mode["v"],
        vault_addr_fn=lambda: "http://127.0.0.1:8200",
        settings=settings,
    )
    reg = IntegrationRegistry(svc.store)
    reg.register(vault)

    # 1. Sealed Vault (503) in live mode returns UNAVAILABLE with VAULT_SEALED_OR_UNINIT
    class _SealedSys:
        def read_health_status(self, method="GET"):
            return SimpleNamespace(status_code=503, json=lambda: {"sealed": True, "initialized": True})

    monkeypatch.setattr(hvac, "Client", lambda **kw: SimpleNamespace(sys=_SealedSys(), token=None))
    hc_sealed = vault.health_check()
    assert hc_sealed.status == AdapterHealthStatus.UNAVAILABLE
    assert hc_sealed.error_classification == "VAULT_SEALED_OR_UNINIT"

    # 2. Unsealed Vault + Kubernetes auth + KV write/read + zero-secret audit trail
    kv_mem = {}

    class _FakeK8s:
        def login(self, role, jwt, mount_point="kubernetes"):
            return {"auth": {"client_token": "s.vault-client-token-secret-123"}}

    class _FakeKvV2:
        def create_or_update_secret(self, path, secret, mount_point="secret"):
            kv_mem[f"{mount_point}/{path}"] = dict(secret)
            return {"data": {"version": 1, "created_time": "2026-12-02T00:00:00Z"}}

        def read_secret_version(self, path, mount_point="secret"):
            return {"data": {"data": kv_mem[f"{mount_point}/{path}"], "metadata": {"version": 1}}}

    class _FakeLiveSys:
        def read_health_status(self, method="GET"):
            return SimpleNamespace(status_code=200, json=lambda: {"sealed": False, "initialized": True, "version": "1.15.4"})

        def list_mounted_secrets_engines(self):
            return {"data": {"secret/": {"type": "kv"}, "transit/": {"type": "transit"}, "database/": {"type": "database"}}}

    class _FakeToken:
        def lookup_self(self):
            return {"data": {"id": "s.vault-client-token-secret-123", "display_name": "k8s-app", "policies": ["platform-read-policy"], "ttl": 300, "renewable": True}}

    class _FakeClient:
        def __init__(self, **kw):
            self.token = kw.get("token")
            self.auth = SimpleNamespace(kubernetes=_FakeK8s(), token=_FakeToken())
            self.sys = _FakeLiveSys()
            self.secrets = SimpleNamespace(kv=SimpleNamespace(v2=_FakeKvV2()))

    monkeypatch.setattr(hvac, "Client", _FakeClient)
    hc_live = vault.health_check()
    assert hc_live.status == AdapterHealthStatus.LIVE
    assert hc_live.version == "1.15.4"

    # auth_status MUST redact raw token ID
    auth_res = reg.execute("vault", OperationRequest(operation="auth_status", actor=secop))
    assert "s.vault-client-token-secret-123" not in json.dumps(auth_res.to_dict())
    assert auth_res.data["auth_method"] == "kubernetes"

    # KV write & read require proper RBAC (Developer denied KV read)
    with pytest.raises(AuthorizationError):
        reg.execute("vault", OperationRequest(operation="kv_read", actor=dev, params={"path": "app/db"}))

    super_pw = "MyUltraSecretDBPassword#2026"
    w_res = reg.execute("vault", OperationRequest(operation="kv_write", actor=secop, params={"path": "app/db", "secret_data": {"db_pass": super_pw}}))
    assert w_res.status == "SUCCEEDED"
    r_res = reg.execute("vault", OperationRequest(operation="kv_read", actor=secop, params={"path": "app/db"}))
    assert r_res.data["secret_data"]["db_pass"] == super_pw

    # Verify audit trail contains ZERO secret payloads or tokens
    events = svc.query_audit_events(sec_tok, domain="vault")["events"]
    dump_audit = json.dumps(events)
    assert super_pw not in dump_audit
    assert "s.vault-client-token-secret-123" not in dump_audit
    assert "secret-k8s-jwt" not in dump_audit


def test_prometheus_adapter_live_queries_and_no_live_fabrication(tmp_path, monkeypatch):
    svc, admin, secop, dev, obs, _, admin_tok = _setup(tmp_path)
    mode = {"v": "live"}
    prom = PrometheusAdapter(svc.store, svc.job_service, mode_fn=lambda: mode["v"], prom_url_fn=lambda: "http://127.0.0.1:9090")
    reg = IntegrationRegistry(svc.store)
    reg.register(prom)

    # Unreachable live Prometheus MUST raise ExternalIntegrationError rather than fabricating LIVE data
    monkeypatch.setattr(requests, "get", lambda *a, **kw: (_ for _ in ()).throw(requests.ConnectionError("refused")))
    assert prom.health_check().status == AdapterHealthStatus.UNAVAILABLE
    with pytest.raises(ExternalIntegrationError):
        reg.execute("prometheus", OperationRequest(operation="instant_query", actor=obs, params={"query": "up"}))

    # Mock healthy HTTP API responses
    def _fake_prom_get(url, params=None, timeout=2.0):
        if url.endswith("/-/healthy"):
            return SimpleNamespace(status_code=200, text="Prometheus Server is Healthy.")
        if url.endswith("/api/v1/query"):
            return SimpleNamespace(status_code=200, json=lambda: {"status": "success", "data": {"resultType": "vector", "result": [{"metric": {"job": "api"}, "value": [1700000000, "0.21"]}]}})
        if url.endswith("/api/v1/query_range"):
            return SimpleNamespace(status_code=200, json=lambda: {"status": "success", "data": {"resultType": "matrix", "result": [{"metric": {"job": "api"}, "values": [[1, "0.21"], [2, "0.24"]]}]}})
        if url.endswith("/api/v1/targets"):
            return SimpleNamespace(status_code=200, json=lambda: {"status": "success", "data": {"activeTargets": [{"labels": {"job": "cloudforge", "instance": "127.0.0.1:9101"}, "health": "up", "lastScrape": "now", "lastError": ""}], "droppedTargets": []}})
        if url.endswith("/api/v1/rules"):
            return SimpleNamespace(status_code=200, json=lambda: {"status": "success", "data": {"groups": [{"name": "cloudforge", "rules": [{"name": "NodeOOMRisk"}]}]}})
        return SimpleNamespace(status_code=200, json=lambda: {"status": "success", "data": {"alerts": [{"labels": {"alertname": "NodeOOMRisk"}, "state": "firing"}]}})

    monkeypatch.setattr(requests, "get", _fake_prom_get)
    assert prom.health_check().status == AdapterHealthStatus.LIVE
    q_res = reg.execute("prometheus", OperationRequest(operation="instant_query", actor=obs, params={"query": "http_request_duration_seconds"}))
    assert q_res.provenance == "LIVE_MEASURED"
    assert q_res.data["result"][0]["value"][1] == "0.21"
    assert q_res.data["query_duration_ms"] >= 0.0

    rng_res = reg.execute("prometheus", OperationRequest(operation="range_query", actor=obs, params={"query": "up"}))
    assert rng_res.data["resultType"] == "matrix"
    tgt_res = reg.execute("prometheus", OperationRequest(operation="targets", actor=obs))
    assert tgt_res.data["activeTargets"][0]["health"] == "up"


def test_alertmanager_adapter_state_separation_and_silence_lifecycle(tmp_path, monkeypatch):
    svc, admin, secop, dev, obs, _, admin_tok = _setup(tmp_path)

    # Seed one real FIRING alert via simulate_alert_thresholds? No, directly insert a FIRING alert in monitoring_alerts
    with svc.store.connect(immediate=True) as conn:
        conn.execute(
            """
            INSERT INTO monitoring_alerts (
                id, cluster_id, alert_name, severity, metric_name, current_value, threshold,
                source_state, ack_state, silence_state, provenance, fired_at
            ) VALUES ('al-1', NULL, 'NodeOOMRisk', 'critical', 'node_memory_utilization_ratio', '93%', '> 88%',
                      'FIRING', 'UNACKNOWLEDGED', 'NONE', 'LIVE_MEASURED', '2026-12-02T00:00:00Z')
            """
        )

    am = AlertmanagerAdapter(svc.store, svc.job_service, mode_fn=lambda: "live", am_url_fn=lambda: "http://127.0.0.1:9093")
    reg = IntegrationRegistry(svc.store)
    reg.register(am)

    created_silences = []
    deleted_silences = []

    monkeypatch.setattr(
        requests,
        "get",
        lambda url, **kw: SimpleNamespace(
            status_code=200,
            json=lambda: (
                {"config": {"receivers": [{"name": "sre-pagerduty"}]}}
                if url.endswith("/api/v2/status")
                else ([{"id": "sil-live-99", "status": {"state": "active"}}] if url.endswith("/silences") else [{"labels": {"alertname": "NodeOOMRisk", "severity": "critical"}, "status": {"state": "active", "silencedBy": created_silences}}])
            ),
        ),
    )
    monkeypatch.setattr(
        requests,
        "post",
        lambda url, json=None, timeout=2.0: (created_silences.append("sil-live-99"), SimpleNamespace(status_code=200, json=lambda: {"silenceID": "sil-live-99"}))[1],
    )
    monkeypatch.setattr(
        requests,
        "delete",
        lambda url, timeout=2.0: (deleted_silences.append(url.rsplit("/", 1)[-1]), SimpleNamespace(status_code=200))[1],
    )

    assert am.health_check().status == AdapterHealthStatus.LIVE

    # Observer cannot acknowledge or create silence
    with pytest.raises(AuthorizationError):
        reg.execute("alertmanager", OperationRequest(operation="acknowledge_alert", actor=obs, params={"alert_id": "al-1"}))

    # Acknowledge alert: source_state stays FIRING, ack_state becomes ACKNOWLEDGED, silence_state stays NONE
    ack_res = reg.execute("alertmanager", OperationRequest(operation="acknowledge_alert", actor=admin, params={"alert_id": "al-1", "ack_note": "Investigating memory spike"}))
    assert ack_res.data["source_state"] == "FIRING"
    assert ack_res.data["ack_state"] == "ACKNOWLEDGED"

    # Create Alertmanager silence: source_state STILL stays FIRING!
    sil_res = reg.execute("alertmanager", OperationRequest(operation="create_silence", actor=admin, params={"alert_id": "al-1", "duration_minutes": 45, "comment": "Maintenance"}))
    assert sil_res.data["silence_id"] == "sil-live-99"
    assert sil_res.data["source_state"] == "FIRING"
    assert sil_res.data["silence_state"] == "SILENCED"

    with svc.store.connect() as conn:
        row = conn.execute("SELECT source_state, ack_state, silence_state, alertmanager_silence_id FROM monitoring_alerts WHERE id = 'al-1'").fetchone()
        assert row["source_state"] == "FIRING"
        assert row["ack_state"] == "ACKNOWLEDGED"
        assert row["silence_state"] == "SILENCED"
        assert row["alertmanager_silence_id"] == "sil-live-99"

    # Delete/expire silence clears silence_state while leaving source_state=FIRING
    del_res = reg.execute("alertmanager", OperationRequest(operation="delete_silence", actor=admin, params={"silence_id": "sil-live-99"}))
    assert del_res.data["silence_state"] == "NONE"
    assert deleted_silences == ["sil-live-99"]

    rec_res = reg.execute("alertmanager", OperationRequest(operation="list_receivers", actor=obs))
    assert rec_res.data["receivers"][0]["name"] == "sre-pagerduty"
