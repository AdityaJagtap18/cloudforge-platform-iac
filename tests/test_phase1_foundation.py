import base64
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.services.platform_service import CloudForgePlatformService
from src.services.reaper_worker import LeaseReaperWorker
from src.utils.config import ConfigService, parse_duration_seconds
from src.utils.errors import AuthorizationError, ConcurrencyLockError, ValidationError


def _new_svc(tmp_path):
    return CloudForgePlatformService(
        environment="local",
        db_path=str(tmp_path / "cloudforge.db"),
        data_dir=str(tmp_path / "data"),
    )


def _login_admin(svc):
    return svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]


def _login_secop(svc):
    return svc.auth.login("secop", "CloudForgeSecOp#2026")["session_token"]


def _login_dev(svc):
    return svc.auth.login("developer", "CloudForgeDev#2026")["session_token"]


def test_config_service_validation_and_env_file(tmp_path, monkeypatch):
    env_path = tmp_path / ".env"
    env_path.write_text(
        "\n".join(
            [
                "ENVIRONMENT=staging",
                "VAULT_ADDR=http://127.0.0.1:8200",
                "VAULT_TOKEN=s.real-staging-token-1234",
                "VAULT_DEFAULT_LEASE_TTL=5m",
                "VAULT_MAX_LEASE_TTL=24h",
                "PROMETHEUS_URL=http://127.0.0.1:9090",
                "GRAFANA_URL=http://127.0.0.1:3000",
                "GRAFANA_ADMIN_PASSWORD=StrongGrafana#2026",
            ]
        ),
        encoding="utf-8",
    )
    for k in (
        "ENVIRONMENT",
        "VAULT_ADDR",
        "VAULT_TOKEN",
        "VAULT_DEFAULT_LEASE_TTL",
        "VAULT_MAX_LEASE_TTL",
        "PROMETHEUS_URL",
        "GRAFANA_URL",
        "GRAFANA_ADMIN_PASSWORD",
    ):
        monkeypatch.delenv(k, raising=False)

    cfg = ConfigService(env_file=str(env_path))
    runtime = cfg.get_runtime_settings()
    assert runtime["environment"] == "staging"
    assert runtime["vault_default_lease_ttl_seconds"] == 300
    assert runtime["vault_max_lease_ttl_seconds"] == 86400
    assert runtime["vault_token"] == "****1234"
    assert runtime["warnings"] == []

    # Invalid duration raises ValidationError
    with pytest.raises(ValidationError):
        parse_duration_seconds("not-a-duration")

    # Production rejects default insecure credentials
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("VAULT_TOKEN", "root")
    with pytest.raises(ValidationError):
        cfg.get_runtime_settings()

    monkeypatch.setenv("VAULT_TOKEN", "prod-secure-token-xyz9")
    monkeypatch.setenv("GRAFANA_ADMIN_PASSWORD", "admin")
    with pytest.raises(ValidationError):
        cfg.get_runtime_settings()

    # default TTL > max TTL rejected
    monkeypatch.setenv("GRAFANA_ADMIN_PASSWORD", "SafeProdPass!2026")
    monkeypatch.setenv("VAULT_DEFAULT_LEASE_TTL", "48h")
    monkeypatch.setenv("VAULT_MAX_LEASE_TTL", "24h")
    with pytest.raises(ValidationError):
        cfg.get_runtime_settings()


def test_job_recovery_preserves_live_pid_and_compensates_dead_jobs(tmp_path):
    svc = _new_svc(tmp_path)
    tok = _login_admin(svc)
    actor = svc.auth.resolve_actor(tok)

    # Deploy staging baseline so terraform_state_metadata & kubernetes_clusters exist for compensation check
    svc.environment = "staging"
    plan = svc.plan_terraform(tok, "staging", 3)
    svc.apply_terraform(tok, plan["data"]["plan_id"], confirm=True)

    with svc.store.connect() as conn:
        orig_nodes_json = conn.execute(
            "SELECT nodes_snapshot_json FROM kubernetes_clusters WHERE environment = 'staging'"
        ).fetchone()["nodes_snapshot_json"]
    orig_nodes = json.loads(orig_nodes_json)

    # Spawn a guaranteed-alive sibling OS process
    live_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
    # Spawn & wait for a guaranteed-dead OS PID
    dead_proc = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_proc.wait(timeout=5)
    dead_pid = dead_proc.pid

    try:
        now = time.time()
        with svc.store.connect(immediate=True) as conn:
            # 1. Live sibling PID with expired heartbeat MUST remain RUNNING
            conn.execute(
                """
                INSERT INTO background_jobs (
                    id, job_type, idempotency_key, resource_lock_key, status, progress_pct,
                    cancel_requested, worker_id, worker_host, owner_pid, heartbeat_at, lease_expires_at, initiated_by, created_at
                ) VALUES ('job-live-sib', 'terraform_apply', 'idem-live-sib', 'tf:local', 'RUNNING', 50, 0,
                          'w-sib', ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')
                """,
                (svc.store.worker_host, live_proc.pid, now - 120, now - 30, actor.user_id),
            )

            # 2. Dead Terraform job with expired heartbeat MUST be recovered & flag needs_reconciliation = 1
            conn.execute(
                """
                INSERT INTO background_jobs (
                    id, job_type, idempotency_key, resource_lock_key, status, progress_pct,
                    cancel_requested, pre_operation_snapshot_json, worker_id, worker_host, owner_pid,
                    heartbeat_at, lease_expires_at, initiated_by, created_at
                ) VALUES ('job-dead-tf', 'terraform_apply', 'idem-dead-tf', 'tf:staging', 'RUNNING', 40, 0,
                          ?, 'w-dead', ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')
                """,
                (json.dumps({"environment": "staging"}), svc.store.worker_host, dead_pid, now - 120, now - 30, actor.user_id),
            )
            conn.execute(
                """
                INSERT INTO operation_locks (lock_key, job_id, owner_user_id, worker_id, worker_host, owner_pid, acquired_at, heartbeat_at, expires_at)
                VALUES ('tf:staging', 'job-dead-tf', ?, 'w-dead', ?, ?, ?, ?, ?)
                """,
                (actor.user_id, svc.store.worker_host, dead_pid, now - 120, now - 120, now + 600),
            )

            # 3. Dead Chaos job with mutated nodes snapshot MUST restore cluster snapshot & mark INTERRUPTED_RECOVERED
            mutated_nodes = [dict(n) for n in orig_nodes]
            mutated_nodes[0]["schedulable"] = False
            conn.execute(
                "UPDATE kubernetes_clusters SET nodes_snapshot_json = ? WHERE environment = 'staging'",
                (json.dumps(mutated_nodes),),
            )
            conn.execute(
                """
                INSERT INTO background_jobs (
                    id, job_type, idempotency_key, resource_lock_key, status, progress_pct,
                    cancel_requested, pre_operation_snapshot_json, worker_id, worker_host, owner_pid,
                    heartbeat_at, lease_expires_at, initiated_by, created_at
                ) VALUES ('job-dead-chaos', 'chaos_experiment', 'idem-dead-chaos', 'chaos:staging', 'RUNNING', 50, 0,
                          ?, 'w-dead', ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')
                """,
                (
                    json.dumps({"environment": "staging", "nodes": orig_nodes}),
                    svc.store.worker_host,
                    dead_pid,
                    now - 120,
                    now - 30,
                    actor.user_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO chaos_experiments (
                    id, job_id, scenario_type, environment, provenance, pre_experiment_state_json,
                    mutations_applied_json, injected_fault, failover_mechanism, measured_rto_seconds,
                    rpo_records_lost, status, cleanup_verified, initiated_by, executed_at
                ) VALUES ('exp-crashed', 'job-dead-chaos', 'node_oom_kill', 'staging', 'LOCAL_SIMULATED',
                          ?, ?, 'cordon', 'reschedule', 0.0, 0, 'INJECTING', 0, ?, '2026-01-01T00:00:00Z')
                """,
                (
                    json.dumps({"environment": "staging", "nodes": orig_nodes}),
                    json.dumps([{"type": "cordon_sim", "node": orig_nodes[0]["node"], "was_schedulable": True}]),
                    actor.user_id,
                ),
            )

        recovered = svc.store.recover_stale_jobs()
        assert recovered == 2

        with svc.store.connect() as conn:
            sib = conn.execute("SELECT status FROM background_jobs WHERE id = 'job-live-sib'").fetchone()
            assert sib["status"] == "RUNNING"

            tf_job = conn.execute("SELECT status FROM background_jobs WHERE id = 'job-dead-tf'").fetchone()
            assert tf_job["status"] == "INTERRUPTED"
            lock_row = conn.execute("SELECT * FROM operation_locks WHERE lock_key = 'tf:staging'").fetchone()
            assert lock_row is None
            tf_state = conn.execute(
                "SELECT needs_reconciliation FROM terraform_state_metadata WHERE environment = 'staging'"
            ).fetchone()
            assert tf_state["needs_reconciliation"] == 1

            chaos_job = conn.execute("SELECT status FROM background_jobs WHERE id = 'job-dead-chaos'").fetchone()
            assert chaos_job["status"] == "INTERRUPTED"
            chaos_exp = conn.execute("SELECT status, cleanup_verified FROM chaos_experiments WHERE id = 'exp-crashed'").fetchone()
            assert chaos_exp["status"] == "INTERRUPTED_RECOVERED"
            assert chaos_exp["cleanup_verified"] == 1
            restored_nodes = json.loads(
                conn.execute("SELECT nodes_snapshot_json FROM kubernetes_clusters WHERE environment = 'staging'").fetchone()[
                    "nodes_snapshot_json"
                ]
            )
            assert restored_nodes == orig_nodes
    finally:
        live_proc.terminate()
        live_proc.wait(timeout=5)


def test_job_service_pgid_cancellation_retry_and_locking(tmp_path):
    svc = _new_svc(tmp_path)
    admin_tok = _login_admin(svc)
    dev_tok = _login_dev(svc)
    admin_actor = svc.auth.resolve_actor(admin_tok)

    # Launch real subprocess in new session (own PGID) via JobService
    def _long_subproc(jid):
        cp = svc.job_service.run_monitored_subprocess(
            jid,
            [sys.executable, "-c", "import time; time.sleep(20)"],
            cwd=str(tmp_path),
            timeout_seconds=30,
        )
        return {"returncode": cp.returncode}

    job_id = svc.job_service.submit_async_job(
        admin_actor,
        "sleep_task",
        "lock:test-sleep",
        _long_subproc,
        snapshot={"msg": "ok"},
    )

    # Lock contention returns ConcurrencyLockError
    with pytest.raises(ConcurrencyLockError):
        svc.job_service.create_job(admin_actor, "sleep_task", "lock:test-sleep")

    # Wait until child_pgid is persisted
    pgid = None
    for _ in range(30):
        j = svc.get_job(admin_tok, job_id)
        if j.get("child_pgid"):
            pgid = int(j["child_pgid"])
            break
        time.sleep(0.05)
    assert pgid is not None

    # Non-owner developer cannot cancel admin's job
    with pytest.raises(AuthorizationError):
        svc.cancel_job(dev_tok, job_id)

    # Admin cancels -> terminates PGID and marks job CANCELLED
    res_cancel = svc.cancel_job(admin_tok, job_id)
    assert res_cancel["cancel_requested"] is True
    final = svc.job_service.wait_for_job(job_id, timeout=6.0)
    assert final["status"] == "CANCELLED"
    with pytest.raises(ProcessLookupError):
        os.killpg(pgid, 0)

    # Retry test using registered handler
    def _retryable_handler(actor, snap, jid):
        if snap.get("should_fail"):
            raise RuntimeError("transient error")
        return {"recovered": True, "val": snap.get("val", 42)}

    svc.job_service.register_handler("demo_retry", _retryable_handler)
    failed_id = svc.job_service.submit_async_job(
        admin_actor,
        "demo_retry",
        "lock:retry",
        lambda jid: _retryable_handler(admin_actor, {"should_fail": True}, jid),
        snapshot={"should_fail": False, "val": 99},
    )
    failed_row = svc.job_service.wait_for_job(failed_id, timeout=5.0)
    assert failed_row["status"] == "FAILED"

    retry_res = svc.retry_job(admin_tok, failed_id)
    new_id = retry_res["new_job_id"]
    retried_row = svc.job_service.wait_for_job(new_id, timeout=5.0)
    assert retried_row["status"] == "SUCCEEDED"
    assert retried_row["parent_job_id"] == failed_id
    assert json.loads(retried_row["result_json"])["val"] == 99


def test_lease_reaper_expiry_retry_and_escalation(tmp_path):
    svc = _new_svc(tmp_path)
    sec_tok = _login_secop(svc)

    # 1. TTL-elapsed ACTIVE lease transitions to EXPIRED via sweep_expired_leases -> LeaseReaperWorker
    lease = svc.issue_db_credential(sec_tok, role_name="readonly", ttl_seconds=60)
    lease_id = lease["data"]["lease_id"]
    with svc.store.connect(immediate=True) as conn:
        conn.execute("UPDATE vault_leases SET expires_at = ? WHERE lease_id = ?", (time.time() - 5, lease_id))

    sweep_res = svc.sweep_expired_leases(sec_tok)
    assert sweep_res["expired_count"] == 1
    with svc.store.connect() as conn:
        assert conn.execute("SELECT status FROM vault_leases WHERE lease_id = ?", (lease_id,)).fetchone()["status"] == "EXPIRED"

    # 2. REVOCATION_PENDING retries with backoff and recovers on Vault availability
    lease2 = svc.issue_db_credential(sec_tok, role_name="app_worker", ttl_seconds=120)["data"]["lease_id"]
    lease3 = svc.issue_db_credential(sec_tok, role_name="readonly", ttl_seconds=120)["data"]["lease_id"]

    with svc.store.connect(immediate=True) as conn:
        conn.execute(
            "UPDATE vault_leases SET status = 'REVOCATION_PENDING', revocation_attempts = 1, next_retry_at = ? WHERE lease_id = ?",
            (time.time() - 1, lease2),
        )
        conn.execute(
            "UPDATE vault_leases SET status = 'REVOCATION_PENDING', revocation_attempts = 0, next_retry_at = ? WHERE lease_id = ?",
            (time.time() - 1, lease3),
        )

    def _mock_vault_revoke(vault_addr, lid):
        if lid == lease3:
            raise RuntimeError("Vault 503 sealed")

    reaper = LeaseReaperWorker(
        svc.store,
        vault_mode_fn=lambda: "live",
        vault_addr_fn=lambda: "http://127.0.0.1:8200",
        revoke_http_fn=_mock_vault_revoke,
    )
    res1 = reaper.sweep_once()
    assert res1["revoked_count"] == 1
    assert res1["failed_count"] == 0

    # Simulate repeated failures on lease3 up to MAX_REVOCATION_ATTEMPTS (10) -> escalates to REVOCATION_FAILED + critical alert
    for attempt in range(2, LeaseReaperWorker.MAX_REVOCATION_ATTEMPTS + 1):
        with svc.store.connect(immediate=True) as conn:
            conn.execute("UPDATE vault_leases SET next_retry_at = ? WHERE lease_id = ?", (time.time() - 1, lease3))
        out = reaper.sweep_once()
        if attempt < LeaseReaperWorker.MAX_REVOCATION_ATTEMPTS:
            assert out["failed_count"] == 0
        else:
            assert out["failed_count"] == 1

    with svc.store.connect() as conn:
        r3 = conn.execute("SELECT status, revocation_attempts, last_revocation_error FROM vault_leases WHERE lease_id = ?", (lease3,)).fetchone()
        assert r3["status"] == "REVOCATION_FAILED"
        assert r3["revocation_attempts"] == 10
        assert "Vault 503 sealed" in r3["last_revocation_error"]
        alert = conn.execute(
            "SELECT severity, source_state, current_value FROM monitoring_alerts WHERE alert_name = 'VaultRevocationFailed'"
        ).fetchone()
        assert alert is not None
        assert alert["severity"] == "critical"
        assert alert["source_state"] == "FIRING"


def test_transit_kek_rotation_preserves_old_ciphertexts(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDFORGE_TRANSIT_KEK", raising=False)
    svc = _new_svc(tmp_path)
    sec_tok = _login_secop(svc)

    ct_v1 = svc.transit_encrypt(sec_tok, "secret-payload-v1")["data"]["ciphertext"]
    svc.rotate_transit_key(sec_tok, confirm=True)
    ct_v2 = svc.transit_encrypt(sec_tok, "secret-payload-v2")["data"]["ciphertext"]
    assert ct_v1.startswith("vault:v1:")
    assert ct_v2.startswith("vault:v2:")

    new_kek_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    rot_res = svc.rotate_transit_kek(sec_tok, new_kek_b64=new_kek_b64, confirm=True)
    assert rot_res["data"]["old_kek_version"] == 1
    assert rot_res["data"]["new_kek_version"] == 2
    assert rot_res["data"]["rewrapped_dek_count"] == 2

    with svc.store.connect() as conn:
        kek_vers = [r["kek_version"] for r in conn.execute("SELECT kek_version FROM vault_transit_keys").fetchall()]
        assert kek_vers == [2, 2]

    # Cold-reloaded service decrypts both v1 and v2 ciphertexts seamlessly with KEK v2
    svc_reloaded = _new_svc(tmp_path)
    sec_tok2 = svc_reloaded.auth.login("secop", "CloudForgeSecOp#2026")["session_token"]
    assert svc_reloaded.transit_decrypt(sec_tok2, ct_v1)["data"]["plaintext"] == "secret-payload-v1"
    assert svc_reloaded.transit_decrypt(sec_tok2, ct_v2)["data"]["plaintext"] == "secret-payload-v2"


def test_prometheus_exporter_http_and_alert_rule_parity(tmp_path):
    svc = _new_svc(tmp_path)
    admin_tok = _login_admin(svc)
    sec_tok = _login_secop(svc)

    # Issue an active lease & record sample so SQLite metrics have live rows
    svc.issue_db_credential(sec_tok, role_name="readonly", ttl_seconds=120)
    svc.get_grafana_panel_data(admin_tok, "local")

    port = svc.start_metrics_exporter(admin_tok, port=0, host="127.0.0.1")
    try:
        resp = requests.get(f"http://127.0.0.1:{port}/metrics", timeout=3.0)
        assert resp.status_code == 200
        body = resp.text
        for metric_name in (
            "http_requests_total",
            'http_request_duration_seconds{quantile="0.99"}',
            "node_memory_utilization_ratio",
            "vault_secret_lease_count",
            "vault_active_lease_min_ttl_seconds",
        ):
            assert metric_name in body
        assert "vault_secret_lease_count 1.0" in body
    finally:
        svc.stop_metrics_exporter()

    # Contract parity across Prometheus alert_rules.yml and Helm prometheus-rules.yaml
    rules_resp = svc.get_alert_rules(admin_tok)
    rules = rules_resp["data"]["rules"]
    by_alert = {r["alert"]: r for r in rules}
    assert "vault_active_lease_min_ttl_seconds < 45" in by_alert["VaultLeaseNearExpiry"]["expr"]
    assert "vault_active_lease_min_ttl_seconds < 45" in by_alert["VaultDynamicSecretLeaseExpiring"]["expr"]
    assert "0.88" in by_alert["NodeOOMRisk"]["expr"]
    assert "0.88" in by_alert["NodeMemoryPressureCritical"]["expr"]


def test_user_admin_maintenance_k8s_probe_hpa_and_grafana_health(tmp_path, monkeypatch):
    svc = _new_svc(tmp_path)
    admin_tok = _login_admin(svc)

    # 1. User admin create -> role update -> login -> deactivate blocks access
    created = svc.user_admin.create_or_update_user(admin_tok, "sre_temp", "sre_temp@cloudforge.internal", "TempPass#2026!", "Developer")
    temp_uid = created["user_id"]
    temp_login = svc.auth.login("sre_temp", "TempPass#2026!")
    temp_tok = temp_login["session_token"]
    assert temp_login["role_name"] == "Developer"

    svc.user_admin.create_or_update_user(admin_tok, "sre_temp", "sre_temp@cloudforge.internal", "TempPass#2026!", "SRE / Infrastructure Operator")
    re_login = svc.auth.login("sre_temp", "TempPass#2026!")
    assert svc.auth.resolve_actor(re_login["session_token"]).role_name == "SRE / Infrastructure Operator"

    svc.user_admin.update_account_status(admin_tok, temp_uid, "deactivate")
    with pytest.raises(Exception):
        svc.auth.login("sre_temp", "TempPass#2026!")

    # 2. DB maintenance checkpoint + integrity check + SQLite backup file
    maint = svc.run_db_maintenance(admin_tok)
    assert maint["integrity"] == "ok"
    assert os.path.exists(maint["backup_path"])

    # 3. HPA status & Grafana health probe
    hpa = svc.get_hpa_status(admin_tok, "local", "cloudforge-api")["data"]
    assert hpa["min_replicas"] == 3
    assert hpa["max_replicas"] == 15
    assert hpa["target_cpu_utilization_pct"] == 70

    graf = svc.check_grafana_health(admin_tok)["data"]
    assert "healthy" in graf and "url" in graf

    # 4. Kubernetes SDK probe uses load_kube_config + CoreV1Api instead of hardcoded False
    fake_kc = tmp_path / "kubeconfig"
    fake_kc.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
    monkeypatch.setenv("KUBECONFIG", str(fake_kc))

    import kubernetes.client as k8s_client
    import kubernetes.config as k8s_config

    class _FakeCoreV1:
        def get_api_resources(self, **kwargs):
            return SimpleNamespace(resources=["pods", "services", "nodes"])

    monkeypatch.setattr(k8s_config, "load_kube_config", lambda config_file=None: None)
    monkeypatch.setattr(k8s_client, "CoreV1Api", _FakeCoreV1)

    conn_res = svc.test_all_connections(admin_tok)
    assert conn_res["probes"]["kubernetes"]["status"] == "CONNECTED"
    assert conn_res["probes"]["kubernetes"]["health_state"] == "AVAILABLE"
    assert "3 core resources" in conn_res["probes"]["kubernetes"]["detail"]


def test_schema_migrations_upgrade_idempotency_and_data_preservation(tmp_path):
    import sqlite3
    from src.services.persistence import CloudForgeStore

    db_file = tmp_path / "legacy_v210.db"
    data_dir = tmp_path / "data_mig"
    # First bootstrap full store, then downgrade schema back to v2.1.0 style (drop v2.1.1+ artifacts)
    # while inserting a custom config record to verify data preservation during upgrade.
    store1 = CloudForgeStore(db_path=str(db_file), data_dir=str(data_dir))
    with store1.connect(immediate=True) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO system_configs (key, value_text, is_secret, category, updated_at) "
            "VALUES ('custom_preserve_check', 'preserved_val', 0, 'general', '2026-01-01T00:00:00Z')"
        )
        conn.execute("DELETE FROM schema_migrations WHERE version IN ('v2.1.1', 'v2.1.2')")
        conn.execute("DROP TABLE IF EXISTS transit_kek_rotations")
        conn.execute("DROP TABLE IF EXISTS integration_health_cache")

    # Simulate an old v2.1.0 background_jobs table WITH proper PRIMARY KEY & FKs, but missing v2.1.1 columns
    raw_conn = sqlite3.connect(str(db_file))
    try:
        raw_conn.execute("PRAGMA foreign_keys=OFF;")
        raw_conn.execute("DROP TABLE background_jobs")
        raw_conn.execute(
            """
            CREATE TABLE background_jobs (
                id TEXT PRIMARY KEY,
                job_type TEXT NOT NULL,
                idempotency_key TEXT UNIQUE NOT NULL,
                resource_lock_key TEXT,
                status TEXT NOT NULL,
                progress_pct INTEGER NOT NULL DEFAULT 0,
                cancel_requested INTEGER NOT NULL DEFAULT 0,
                parent_job_id TEXT REFERENCES background_jobs(id),
                pre_operation_snapshot_json TEXT,
                result_json TEXT,
                error_message TEXT,
                worker_id TEXT NOT NULL,
                worker_host TEXT NOT NULL,
                owner_pid INTEGER NOT NULL,
                child_pgid INTEGER,
                heartbeat_at REAL NOT NULL,
                lease_expires_at REAL NOT NULL,
                initiated_by TEXT REFERENCES users(id),
                created_at TEXT NOT NULL,
                finished_at TEXT
            )
            """
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    # Re-initialize on existing legacy DB -> must cleanly migrate to v2.1.2 and preserve data
    store2 = CloudForgeStore(db_path=str(db_file), data_dir=str(data_dir))
    mig = store2.get_migration_status()
    assert mig["applied_versions"] == ["v2.1.0", "v2.1.1", "v2.1.2"]
    assert mig["compatible"] is True

    with store2.connect() as conn:
        preserved = conn.execute("SELECT value_text FROM system_configs WHERE key = 'custom_preserve_check'").fetchone()
        assert preserved["value_text"] == "preserved_val"

    # Second initialize() is strictly idempotent
    init2 = store2.initialize()
    assert init2["applied_migrations"] == ["v2.1.0", "v2.1.1", "v2.1.2"]


def test_interrupted_kek_rotation_resumes_and_verifies_all_deks(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    monkeypatch.delenv("CLOUDFORGE_TRANSIT_KEK", raising=False)
    svc = _new_svc(tmp_path)
    sec_tok = _login_secop(svc)

    ct_v1 = svc.transit_encrypt(sec_tok, "legacy-dek-v1-secret")["data"]["ciphertext"]
    svc.rotate_transit_key(sec_tok, confirm=True)
    ct_v2 = svc.transit_encrypt(sec_tok, "newer-dek-v2-secret")["data"]["ciphertext"]

    with open(svc.store.kek_file, "r", encoding="utf-8") as f:
        kek_meta = json.load(f)
    old_kek_b64 = kek_meta["key_b64"]
    old_kek = base64.b64decode(old_kek_b64)
    new_kek = secrets.token_bytes(32)
    new_kek_b64 = base64.b64encode(new_kek).decode("ascii")

    # Manually simulate crash mid-rotation: only DEK v2 was re-wrapped to KEK v2; DEK v1 stayed on KEK v1
    with svc.store.connect(immediate=True) as conn:
        row_v2 = conn.execute("SELECT * FROM vault_transit_keys WHERE version = 2").fetchone()
        raw2 = base64.b64decode(row_v2["wrapped_dek_b64"])
        dek2_plain = AESGCM(old_kek).decrypt(raw2[:12], raw2[12:], b"kek:1:dek:2")
        nonce_new = secrets.token_bytes(12)
        wrapped2_new = base64.b64encode(nonce_new + AESGCM(new_kek).encrypt(nonce_new, dek2_plain, b"kek:2:dek:2")).decode("ascii")
        conn.execute("UPDATE vault_transit_keys SET kek_version = 2, wrapped_dek_b64 = ? WHERE id = ?", (wrapped2_new, row_v2["id"]))
        conn.execute(
            "INSERT INTO transit_kek_rotations (rotation_id, old_kek_version, new_kek_version, total_keys, rewrapped_keys, status, started_at) "
            "VALUES ('rot-interrupted-1', 1, 2, 2, 1, 'IN_PROGRESS', '2026-01-01T00:00:00Z')"
        )

    res = svc.rotate_transit_kek(sec_tok, new_kek_b64=new_kek_b64, old_kek_b64=old_kek_b64, confirm=True)["data"]
    assert res["resumed"] is True
    assert res["rewrapped_dek_count"] == 1
    assert res["verified_dek_count"] == 2

    # Both v1 and v2 ciphertexts decrypt under new KEK
    svc_cold = _new_svc(tmp_path)
    sec2 = svc_cold.auth.login("secop", "CloudForgeSecOp#2026")["session_token"]
    assert svc_cold.transit_decrypt(sec2, ct_v1)["data"]["plaintext"] == "legacy-dek-v1-secret"
    assert svc_cold.transit_decrypt(sec2, ct_v2)["data"]["plaintext"] == "newer-dek-v2-secret"


def test_job_fencing_pid_reuse_protection_and_reaper_shutdown(tmp_path):
    svc = _new_svc(tmp_path)
    admin_tok = _login_admin(svc)
    actor = svc.auth.resolve_actor(admin_tok)

    # Atomic claim_job only lets one claimant win the fencing token
    pending_id = svc.job_service.create_job(actor, "demo_claim", "lock:claim-1", initial_status="PENDING")
    t1 = svc.job_service.claim_job(pending_id)
    t2 = svc.job_service.claim_job(pending_id)
    assert t1 == 2
    assert t2 is None
    svc.job_service.finish_job(pending_id, "lock:claim-1", "SUCCEEDED", result={"ok": True}, fencing_token=t1)

    # Live sibling process with expired lease is protected by ReaperWorker (skipped_live_jobs_count >= 1)
    live_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    live_ticks = svc.store.get_process_start_ticks(live_proc.pid)
    try:
        with svc.store.connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO background_jobs (
                    id, job_type, idempotency_key, resource_lock_key, status, progress_pct,
                    cancel_requested, worker_id, worker_host, owner_pid, worker_start_time_ticks,
                    fencing_token, heartbeat_at, lease_expires_at, initiated_by, created_at
                ) VALUES ('job-healthy-slow', 'terraform_plan', 'idem-healthy-slow', NULL, 'RUNNING', 50, 0,
                          'w-slow', ?, ?, ?, 1, ?, ?, ?, '2026-01-01T00:00:00Z')
                """,
                (svc.store.worker_host, live_proc.pid, live_ticks, time.time() - 60, time.time() - 10, actor.user_id),
            )
            # Fake PID reuse: use OUR OWN live os.getpid() but mismatched wrong start ticks -> MUST be recovered!
            conn.execute(
                """
                INSERT INTO background_jobs (
                    id, job_type, idempotency_key, resource_lock_key, status, progress_pct,
                    cancel_requested, worker_id, worker_host, owner_pid, worker_start_time_ticks,
                    fencing_token, heartbeat_at, lease_expires_at, initiated_by, created_at
                ) VALUES ('job-pid-reused', 'terraform_apply', 'idem-pid-reused', NULL, 'RUNNING', 50, 0,
                          'w-reused', ?, ?, '999999999999', 1, ?, ?, ?, '2026-01-01T00:00:00Z')
                """,
                (svc.store.worker_host, os.getpid(), time.time() - 60, time.time() - 10, actor.user_id),
            )

        sweep1 = svc.reaper.sweep_once()
        assert sweep1["skipped_live_jobs_count"] == 1
        assert sweep1["recovered_jobs_count"] == 1

        # Second sweep is strictly idempotent for already-recovered job
        sweep2 = svc.reaper.sweep_once()
        assert sweep2["recovered_jobs_count"] == 0

        assert svc.get_job(admin_tok, "job-healthy-slow")["status"] == "RUNNING"
        assert svc.get_job(admin_tok, "job-pid-reused")["status"] == "INTERRUPTED"

        # Graceful start/stop lifecycle
        reaper_bg = LeaseReaperWorker(
            svc.store,
            vault_mode_fn=lambda: "local_simulated",
            vault_addr_fn=lambda: "http://127.0.0.1:8200",
            interval_seconds=0.1,
        )
        reaper_bg.start()
        reaper_bg.start()  # idempotent start
        time.sleep(0.15)
        reaper_bg.stop(timeout=2.0)
        assert reaper_bg._thread is None
    finally:
        live_proc.terminate()
        live_proc.wait(timeout=5)


def test_metrics_exporter_phase1_metrics_no_secrets_no_duplicate_registration(tmp_path):
    svc = _new_svc(tmp_path)
    admin_tok = _login_admin(svc)
    actor = svc.auth.resolve_actor(admin_tok)

    # Populate integration cache + completed job + sample metrics
    svc.test_all_connections(admin_tok)
    jid = svc.job_service.submit_async_job(actor, "demo_metric", None, lambda _id: {"done": True})
    svc.job_service.wait_for_job(jid, timeout=5.0)
    svc.get_grafana_panel_data(admin_tok, "local")

    # Instantiate two exporter servers independently -> zero duplicate metric registration errors
    from src.services.metrics_exporter import MetricsExporterServer

    exp2 = MetricsExporterServer(svc.store, port=0, host="127.0.0.1")
    port = svc.start_metrics_exporter(admin_tok, port=0, host="127.0.0.1")
    p2 = exp2.start()
    try:
        st = svc.get_metrics_exporter_status(admin_tok)
        assert st["running"] is True
        assert st["port"] == port

        resp = requests.get(f"http://127.0.0.1:{port}/metrics", timeout=3.0)
        assert resp.status_code == 200
        body = resp.text
        for expected in (
            "cloudforge_jobs_all_total",
            'cloudforge_jobs_total{status="SUCCEEDED"}',
            "cloudforge_job_execution_duration_seconds",
            "cloudforge_job_queue_duration_seconds",
            "cloudforge_job_recovery_attempts_total",
            'cloudforge_worker_heartbeat_status{state="healthy"}',
            "cloudforge_integration_available",
            "cloudforge_app_health 1.0",
        ):
            assert expected in body
        # Ensure zero secrets or passwords leaked into /metrics
        assert "CloudForgeAdmin#2026" not in body
        assert "vault_token" not in body
        assert requests.get(f"http://127.0.0.1:{p2}/metrics", timeout=3.0).status_code == 200
    finally:
        exp2.stop()
        svc.stop_metrics_exporter(admin_tok)


def test_integration_health_states_all_five_classifications(tmp_path, monkeypatch):
    import shutil
    import hvac

    svc = _new_svc(tmp_path)
    admin_tok = _login_admin(svc)

    # 1. local_simulated defaults without binaries/services -> SIMULATED (Grafana UNAVAILABLE)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "nonexistent_kubeconfig"))
    res_sim = svc.test_all_connections(admin_tok)
    assert res_sim["probes"]["terraform"]["health_state"] == "SIMULATED"
    assert res_sim["probes"]["helm"]["health_state"] == "SIMULATED"
    assert res_sim["probes"]["kubernetes"]["health_state"] == "SIMULATED"
    assert res_sim["probes"]["vault"]["health_state"] == "SIMULATED"
    assert res_sim["probes"]["prometheus"]["health_state"] == "SIMULATED"
    assert res_sim["probes"]["grafana"]["health_state"] == "UNAVAILABLE"

    # 2. Switch to live mode -> missing binaries classify as NOT_INSTALLED, unreachable services as UNAVAILABLE
    svc.set_adapter_modes(admin_tok, {"terraform": "live", "k8s_helm": "live", "vault": "live", "prometheus": "live"})
    res_live_down = svc.test_all_connections(admin_tok)
    assert res_live_down["probes"]["terraform"]["health_state"] == "NOT_INSTALLED"
    assert res_live_down["probes"]["helm"]["health_state"] == "NOT_INSTALLED"
    assert res_live_down["probes"]["kubernetes"]["health_state"] == "UNAVAILABLE"
    assert res_live_down["probes"]["vault"]["health_state"] == "UNAVAILABLE"
    assert res_live_down["probes"]["prometheus"]["health_state"] == "UNAVAILABLE"

    # 3. Malformed kubeconfig -> MISCONFIGURED
    bad_kc = tmp_path / "bad_kubeconfig"
    bad_kc.write_text("not_a_kubeconfig: [1, 2]\n", encoding="utf-8")
    monkeypatch.setenv("KUBECONFIG", str(bad_kc))
    res_mis = svc.test_all_connections(admin_tok)
    assert res_mis["probes"]["kubernetes"]["health_state"] == "MISCONFIGURED"

    # 4. Healthy mocked executables/SDKs/hvac/HTTP -> AVAILABLE
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/local/bin/{name}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: SimpleNamespace(
            returncode=0,
            stdout='{"terraform_version": "1.8.5"}' if "terraform" in cmd[0] else "v3.14.0",
            stderr="",
        ),
    )

    class _FakeHvacSys:
        def read_health_status(self, method="GET"):
            return SimpleNamespace(status_code=200)

    class _FakeHvacClient:
        def __init__(self, **kw):
            self.sys = _FakeHvacSys()

    monkeypatch.setattr(hvac, "Client", _FakeHvacClient)
    monkeypatch.setattr(requests, "get", lambda url, timeout=1.0: SimpleNamespace(status_code=200))

    good_kc = tmp_path / "good_kubeconfig"
    good_kc.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
    monkeypatch.setenv("KUBECONFIG", str(good_kc))
    import kubernetes.client as k8s_client
    import kubernetes.config as k8s_config

    monkeypatch.setattr(k8s_config, "load_kube_config", lambda config_file=None: None)
    monkeypatch.setattr(k8s_client, "CoreV1Api", lambda: SimpleNamespace(get_api_resources=lambda **kw: SimpleNamespace(resources=["pods"])))

    res_ok = svc.test_all_connections(admin_tok)
    for k in ("terraform", "helm", "kubernetes", "vault", "prometheus", "grafana"):
        assert res_ok["probes"][k]["health_state"] == "AVAILABLE"
        assert res_ok["probes"][k]["status"] == "CONNECTED"
    assert res_ok["available_count"] == 6
