from concurrent.futures import ThreadPoolExecutor
import logging
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import hvac
from hvac import exceptions as hvac_exc
import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.services.metrics_exporter import MetricsExporterServer
from src.services.platform_service import CloudForgePlatformService
from src.services.reaper_worker import LeaseReaperWorker
from src.utils.config import ConfigService
from src.utils.errors import ExternalIntegrationError, ValidationError


def _new_svc(tmp_path, env="local"):
    return CloudForgePlatformService(
        environment=env,
        db_path=str(tmp_path / "cloudforge.db"),
        data_dir=str(tmp_path / "data"),
    )


def test_subprocess_large_output_no_pipe_deadlock_and_bounded_memory(tmp_path):
    svc = _new_svc(tmp_path)
    tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]
    actor = svc.auth.resolve_actor(tok)

    # 1. >512KB stdout + >256KB stderr far exceeds 64KB Linux OS PIPE capacity
    jid = svc.job_service.create_job(actor, "large_pipe_test", None)
    t0 = time.time()
    cp = svc.job_service.run_monitored_subprocess(
        jid,
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('A' * 524288); sys.stderr.write('B' * 262144)",
        ],
        cwd=str(tmp_path),
        timeout_seconds=10,
        max_output_bytes=600_000,
    )
    elapsed = time.time() - t0
    assert elapsed < 5.0
    assert cp.returncode == 0
    assert len(cp.stdout) == 524288
    assert len(cp.stderr) == 262144
    svc.job_service.finish_job(jid, None, "SUCCEEDED")

    # 2. Bounded memory capture truncates cleanly when output exceeds max_output_bytes
    jid2 = svc.job_service.create_job(actor, "bounded_output_test", None)
    cp_bounded = svc.job_service.run_monitored_subprocess(
        jid2,
        [sys.executable, "-c", "print('Z' * 131072)"],
        cwd=str(tmp_path),
        timeout_seconds=10,
        max_output_bytes=4096,
    )
    assert cp_bounded.returncode == 0
    assert "truncated" in cp_bounded.stdout
    assert len(cp_bounded.stdout) < 4300
    svc.job_service.finish_job(jid2, None, "SUCCEEDED")

    # 3. Timeout kills PGID and reaps child cleanly
    jid3 = svc.job_service.create_job(actor, "timeout_pgid_test", None)
    with pytest.raises(TimeoutError):
        svc.job_service.run_monitored_subprocess(
            jid3,
            [sys.executable, "-c", "import time; time.sleep(20)"],
            cwd=str(tmp_path),
            timeout_seconds=1,
        )
    pgid = svc.get_job(tok, jid3)["child_pgid"]
    if pgid:
        with pytest.raises(ProcessLookupError):
            os.killpg(int(pgid), 0)
    svc.job_service.finish_job(jid3, None, "FAILED", error="timeout")


def test_vault_reaper_auth_methods_and_classification(tmp_path, monkeypatch, caplog):
    # Ensure ConfigService accepts Kubernetes auth in production WITHOUT VAULT_TOKEN
    jwt_file = tmp_path / "sa_token"
    secret_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.fake-k8s-jwt-secret"
    jwt_file.write_text(secret_jwt, encoding="utf-8")

    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("VAULT_AUTH_METHOD", "kubernetes")
    monkeypatch.setenv("VAULT_K8S_ROLE", "platform-app-role")
    monkeypatch.setenv("VAULT_K8S_TOKEN_PATH", str(jwt_file))
    monkeypatch.setenv("GRAFANA_ADMIN_PASSWORD", "StrongGrafanaProd#2026")

    settings = ConfigService(auto_load=False).load_settings()
    assert settings.is_production is True
    assert settings.vault_auth_method == "kubernetes"

    svc = CloudForgePlatformService(
        environment="production",
        db_path=str(tmp_path / "prod_k8s.db"),
        data_dir=str(tmp_path / "data_prod"),
    )
    sec_tok = svc.auth.login("secop", "CloudForgeSecOp#2026")["session_token"]
    lease_k8s = svc.issue_db_credential(sec_tok, role_name="readonly", ttl_seconds=60)["data"]["lease_id"]
    lease_tok = svc.issue_db_credential(sec_tok, role_name="readonly", ttl_seconds=60)["data"]["lease_id"]
    with svc.store.connect(immediate=True) as conn:
        conn.execute("UPDATE system_configs SET value_text = 'live' WHERE key = 'adapter_mode_vault'")
        conn.execute(
            "UPDATE vault_leases SET status = 'REVOCATION_PENDING', next_retry_at = ? WHERE lease_id IN (?, ?)",
            (time.time() - 1, lease_k8s, lease_tok),
        )

    auth_calls = []
    revoked_leases = []

    class _FakeK8sAuth:
        def login(self, role, jwt, mount_point="kubernetes"):
            auth_calls.append(("kubernetes", role, mount_point))
            return {"auth": {"client_token": "s.k8s-issued-token"}}

    class _FakeAppRoleAuth:
        def login(self, role_id, secret_id):
            auth_calls.append(("approle", role_id))
            return {"auth": {"client_token": "s.approle-issued-token"}}

    class _FakeSys:
        def __init__(self, parent):
            self.parent = parent

        def revoke_lease(self, lease_id):
            revoked_leases.append((self.parent.token, lease_id))

    class _FakeHvacClient:
        def __init__(self, url=None, timeout=None, token=None):
            self.url = url
            self.token = token
            self.auth = SimpleNamespace(kubernetes=_FakeK8sAuth(), approle=_FakeAppRoleAuth())
            self.sys = _FakeSys(self)

    monkeypatch.setattr(hvac, "Client", _FakeHvacClient)

    # 1. Kubernetes auth + configured reaper revokes pending leases via hvac
    reaper_k8s = LeaseReaperWorker(
        store=svc.store,
        vault_mode_fn=lambda: "live",
        vault_addr_fn=lambda: "http://127.0.0.1:8200",
        settings=settings,
    )
    res1 = reaper_k8s.sweep_once()
    assert res1["revoked_count"] == 2
    assert ("kubernetes", "platform-app-role", "kubernetes") in auth_calls
    assert all(tok == "s.k8s-issued-token" for tok, _ in revoked_leases)

    # 2. Token auth path + 403 VaultAuthError classification without secret leakage
    monkeypatch.setenv("ENVIRONMENT", "local")
    monkeypatch.setenv("VAULT_AUTH_METHOD", "token")
    monkeypatch.setenv("VAULT_TOKEN", "s.super-secret-prod-token-9999")
    tok_settings = ConfigService(auto_load=False).load_settings()

    lease_fail = svc.issue_db_credential(sec_tok, role_name="readonly", ttl_seconds=60)["data"]["lease_id"]
    with svc.store.connect(immediate=True) as conn:
        conn.execute(
            "UPDATE vault_leases SET status = 'REVOCATION_PENDING', next_retry_at = ? WHERE lease_id = ?",
            (time.time() - 1, lease_fail),
        )

    class _ForbiddenSys:
        def revoke_lease(self, lease_id):
            raise hvac_exc.Forbidden("permission denied")

    class _ForbiddenClient:
        def __init__(self, url=None, timeout=None, token=None):
            self.token = token
            self.sys = _ForbiddenSys()

    monkeypatch.setattr(hvac, "Client", _ForbiddenClient)
    with caplog.at_level(logging.WARNING, logger="cloudforge.reaper"):
        reaper_tok = LeaseReaperWorker(
            store=svc.store,
            vault_mode_fn=lambda: "live",
            vault_addr_fn=lambda: "http://127.0.0.1:8200",
            settings=tok_settings,
        )
        res_auth_err = reaper_tok.sweep_once()
    assert res_auth_err["auth_error_count"] == 1

    with svc.store.connect() as conn:
        row = conn.execute("SELECT last_revocation_error FROM vault_leases WHERE lease_id = ?", (lease_fail,)).fetchone()
        assert "[AUTH_ERROR]" in row["last_revocation_error"]
        assert "super-secret-prod-token-9999" not in row["last_revocation_error"]
    assert "super-secret-prod-token-9999" not in caplog.text
    assert secret_jwt not in caplog.text


def test_reaper_observability_health_and_transient_resilience(tmp_path, caplog):
    svc = _new_svc(tmp_path)
    admin_tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]

    fail_flag = {"fail": True}
    orig_recover = svc.store.recover_stale_jobs

    def _flaky_recover():
        if fail_flag["fail"]:
            raise RuntimeError("transient sqlite busy simulation")
        return orig_recover()

    svc.store.recover_stale_jobs = _flaky_recover
    reaper = LeaseReaperWorker(
        store=svc.store,
        vault_mode_fn=lambda: "local_simulated",
        vault_addr_fn=lambda: "http://127.0.0.1:8200",
        interval_seconds=0.08,
    )
    svc.reaper = reaper

    try:
        with caplog.at_level(logging.WARNING, logger="cloudforge.reaper"):
            reaper.start()
            time.sleep(0.25)
            h_degraded = svc.get_reaper_health(admin_tok)
            assert h_degraded["running"] is True
            assert h_degraded["healthy"] is False
            assert h_degraded["consecutive_failures"] >= 1
            assert h_degraded["total_sweep_failures"] >= 1
            assert "RuntimeError" in (h_degraded["last_error"] or "")

            # Thread stayed alive and recovers automatically once transient fault clears
            fail_flag["fail"] = False
            time.sleep(0.25)
            h_ok = svc.get_reaper_health(admin_tok)
            assert h_ok["running"] is True
            assert h_ok["healthy"] is True
            assert h_ok["consecutive_failures"] == 0
            assert h_ok["last_success_at"] is not None
            assert h_ok["last_error"] is None
    finally:
        reaper.stop(timeout=2.0)
        svc.store.recover_stale_jobs = orig_recover

    assert reaper.get_health()["running"] is False
    assert "LeaseReaperWorker sweep failed" in caplog.text


def test_metrics_exporter_threaded_concurrent_scrapes_duplicate_and_port_conflict(tmp_path):
    svc = _new_svc(tmp_path)
    admin_tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]
    svc.reaper.sweep_once()

    port = svc.start_metrics_exporter(admin_tok, port=0, host="127.0.0.1")
    try:
        # 1. Prevent duplicate startup on same active exporter
        with pytest.raises(ValidationError):
            svc.start_metrics_exporter(admin_tok, port=port, host="127.0.0.1")

        # 2. Detect port conflict cleanly when another exporter attempts same port
        conflicting = MetricsExporterServer(svc.store, port=port, host="127.0.0.1")
        with pytest.raises(ExternalIntegrationError):
            conflicting.start()

        # 3. 20 concurrent HTTP scrapes safely read SQLite WAL without errors
        def _scrape(_):
            r = requests.get(f"http://127.0.0.1:{port}/metrics", timeout=3.0)
            assert r.status_code == 200
            return r.text

        with ThreadPoolExecutor(max_workers=10) as pool:
            bodies = list(pool.map(_scrape, range(20)))
        assert len(bodies) == 20
        assert all("cloudforge_app_health 1.0" in b and "cloudforge_reaper_healthy 1.0" in b for b in bodies)
    finally:
        svc.stop_metrics_exporter(admin_tok)

    # 4. After shutdown, re-starting on the freed port succeeds cleanly
    rebound = MetricsExporterServer(svc.store, port=port, host="127.0.0.1")
    try:
        assert rebound.start() == port
    finally:
        rebound.stop()
