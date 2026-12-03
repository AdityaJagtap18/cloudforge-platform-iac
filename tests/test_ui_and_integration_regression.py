"""
Comprehensive functional, RBAC, persistence, crypto, and Streamlit AppTest
regression suite for CloudForge-IaC redesigned control plane.
"""

import os
import sqlite3
import tempfile
import pytest
from streamlit.testing.v1 import AppTest

from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import (
    AuthenticationError,
    AuthorizationError,
    PreconditionError,
    ValidationError,
)


@pytest.fixture
def temp_service(tmp_path):
    db_file = str(tmp_path / "cloudforge_test.db")
    data_dir = str(tmp_path)
    return CloudForgePlatformService(environment="local", db_path=db_file, data_dir=data_dir)


def test_auth_rbac_and_audit_immutability(temp_service):
    # Unauthenticated rejected
    with pytest.raises(AuthenticationError):
        temp_service.get_dashboard_overview("", "local")

    # Login as Developer & Observer
    dev_tok = temp_service.auth.login("developer", "CloudForgeDev#2026")["session_token"]
    obs_tok = temp_service.auth.login("observer", "CloudForgeObs#2026")["session_token"]
    adm_tok = temp_service.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]

    # Developer cannot access privileged reporting_analytics role or destroy terraform
    with pytest.raises(AuthorizationError):
        temp_service.issue_db_credential(dev_tok, "reporting_analytics", 300)
    with pytest.raises(AuthorizationError):
        temp_service.destroy_terraform(dev_tok, "local", "local")
    with pytest.raises(AuthorizationError):
        temp_service.transit_decrypt(dev_tok, "vault:v1:invalid")

    # Observer sees only read-only tabs
    obs_views = temp_service.auth.get_allowed_views(obs_tok)
    assert "Terraform IaC" not in obs_views["allowed_tabs"]
    assert "Dashboard" in obs_views["allowed_tabs"]
    assert "Observability" in obs_views["allowed_tabs"]

    # Audit triggers enforce append-only + hash chain verification passes
    chain = temp_service.verify_audit_chain(adm_tok)
    assert chain["chain_valid"] is True
    assert chain["checked_events"] >= 3

    with pytest.raises(sqlite3.DatabaseError):
        with temp_service.store.connect() as conn:
            conn.execute("DELETE FROM audit_events")

    # Logout invalidates session
    temp_service.auth.logout(obs_tok)
    with pytest.raises(AuthenticationError):
        temp_service.get_dashboard_overview(obs_tok, "local")


def test_terraform_helm_hpa_and_chaos_e2e(temp_service):
    sre_tok = temp_service.auth.login("sre", "CloudForgeSRE#2026")["session_token"]
    adm_tok = temp_service.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]

    # Helm deploy blocked before Terraform apply
    with pytest.raises(PreconditionError):
        temp_service.deploy_helm_release(sre_tok, "local", "cloudforge")

    # Terraform validate -> plan -> apply -> idempotent plan
    val = temp_service.validate_terraform(sre_tok, "local")["data"]
    assert val["hcl_syntax_valid"] is True
    assert len(val["variables_configured"]) > 0

    plan1 = temp_service.plan_terraform(sre_tok, "local", node_count=3)["data"]
    assert plan1["total_resources_to_add"] == 6

    applied = temp_service.apply_terraform(sre_tok, plan1["plan_id"], confirm=True)["data"]
    assert applied["resources_applied_count"] == 6

    # Re-applying same plan fails
    with pytest.raises(ValidationError):
        temp_service.apply_terraform(sre_tok, plan1["plan_id"], confirm=True)

    # Subsequent plan shows 0 changes
    plan2 = temp_service.plan_terraform(sre_tok, "local", node_count=3)["data"]
    assert plan2["total_resources_to_add"] == 0
    assert plan2["total_resources_to_change"] == 0

    # Helm values merge & deploy -> upgrade -> rollback
    vals = temp_service.get_helm_values(sre_tok, "production")["data"]["merged_values"]
    assert vals["replicaCount"] == 6
    assert vals["image"]["repository"] == "cloudforge/core-api"

    d1 = temp_service.deploy_helm_release(sre_tok, "local", "cloudforge", replica_override=3)["data"]
    d2 = temp_service.deploy_helm_release(sre_tok, "local", "cloudforge", replica_override=5)["data"]
    assert d2["revision"] == d1["revision"] + 1
    rb = temp_service.rollback_helm_release(sre_tok, "local", "cloudforge", d1["revision"])["data"]
    assert rb["new_revision"] == d2["revision"] + 1

    # Chaos blocked in production; succeeds in local
    with pytest.raises(AuthorizationError):
        temp_service.run_chaos_experiment(sre_tok, "production", "az_outage", confirm=True)
    chaos = temp_service.run_chaos_experiment(sre_tok, "local", "az_outage", confirm=True)
    assert chaos["data"]["status"] == "SLA_MET"
    assert chaos["data"]["cleanup_verified"] is True

    # SRE cannot destroy; Admin can destroy with matching confirmation
    with pytest.raises(AuthorizationError):
        temp_service.destroy_terraform(sre_tok, "local", "local")
    dest = temp_service.destroy_terraform(adm_tok, "local", "local")["data"]
    assert dest["destroyed_count"] == 6


def test_vault_transit_persistence_and_alert_separation(tmp_path):
    db_file = str(tmp_path / "vault_test.db")
    data_dir = str(tmp_path)
    svc1 = CloudForgePlatformService(environment="local", db_path=db_file, data_dir=data_dir)
    sec_tok = svc1.auth.login("secop", "CloudForgeSecOp#2026")["session_token"]
    sre_tok = svc1.auth.login("sre", "CloudForgeSRE#2026")["session_token"]

    # Issue lease -> verify password NOT stored in SQLite
    cred = svc1.issue_db_credential(sec_tok, "readonly", 300)["data"]
    with svc1.store.connect() as conn:
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(vault_leases)").fetchall()]
        assert "password" not in cols
        audit_text = " ".join(r["details_json"] for r in conn.execute("SELECT details_json FROM audit_events").fetchall())
        assert cred["password"] not in audit_text

    # Transit encrypt (>32B) with svc1 -> instantiate fresh svc2 (simulate restart) -> decrypt & rotate
    secret_payload = "enterprise_db_master_credential_payload_exceeding_32_bytes_length!"
    ct = svc1.transit_encrypt(sec_tok, secret_payload)["data"]["ciphertext"]
    assert ct.startswith("vault:v1:")

    svc2 = CloudForgePlatformService(environment="local", db_path=db_file, data_dir=data_dir)
    dec = svc2.transit_decrypt(sec_tok, ct)["data"]
    assert dec["plaintext"] == secret_payload

    # Tampered ciphertext or version swap rejected cleanly
    with pytest.raises(ValidationError):
        svc2.transit_decrypt(sec_tok, ct[:-4] + "AAAA")
    with pytest.raises(ValidationError):
        svc2.transit_decrypt(sec_tok, ct.replace("vault:v1:", "vault:v2:"))

    # Rotate key v1 -> v2; old v1 still decrypts
    rot = svc2.rotate_transit_key(sec_tok, "platform-data-key", confirm=True)["data"]
    assert rot["new_version"] == 2
    assert svc2.transit_decrypt(sec_tok, ct)["data"]["plaintext"] == secret_payload

    # Renew & revoke lease across restart
    rn = svc2.renew_vault_lease(sec_tok, cred["lease_id"], 300)["data"]
    assert rn["renewed"] is True
    rv = svc2.revoke_vault_lease(sec_tok, cred["lease_id"])["data"]
    assert rv["status"] == "REVOKED"
    with pytest.raises(ValidationError):
        svc2.renew_vault_lease(sec_tok, cred["lease_id"], 100)

    # Provision infra & inject node pressure -> triggers real NodeOOMRisk alert
    plan = svc2.plan_terraform(sre_tok, "local", 3)["data"]
    svc2.apply_terraform(sre_tok, plan["plan_id"], confirm=True)
    svc2.evaluate_node_pressure(sre_tok, "local", "worker-node-02", 95.0, dry_run=False)
    alerts = svc2.sync_alerts(sre_tok, "local")["data"]["alerts"]
    oom = next(a for a in alerts if a["alert_name"] == "NodeOOMRisk")
    assert oom["source_state"] == "FIRING"

    # Cannot fake 'resolve' on firing alert; acknowledge keeps source_state FIRING
    with pytest.raises(ValidationError):
        svc2.acknowledge_or_silence_alert(sre_tok, oom["id"], "resolve")
    ack = svc2.acknowledge_or_silence_alert(sre_tok, oom["id"], "acknowledge", "Checking OOM")
    assert ack["source_state"] == "FIRING"


def test_streamlit_apptest_ui_flows(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDFORGE_DB_PATH", str(tmp_path / "ui_test.db"))
    monkeypatch.setenv("CLOUDFORGE_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ENVIRONMENT", "local")

    app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "streamlit_app.py"))
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception
    # Unauthenticated login form rendered
    assert len(at.text_input) >= 2

    # Sign in as admin
    at.text_input[0].input("admin")
    at.text_input[1].input("CloudForgeAdmin#2026")
    at.button[0].click().run()
    assert not at.exception

    # Authenticated sidebar & Dashboard visible
    nav_labels = [b.label for b in at.sidebar.button]
    assert "Dashboard" in nav_labels
    assert "Terraform IaC" in nav_labels
    assert "Vault & Secrets" in nav_labels
    assert "Settings" in nav_labels

    # Navigate across every major domain page without exception
    for page_name in [
        "Terraform IaC",
        "Kubernetes & Helm",
        "Vault & Secrets",
        "Observability",
        "System Design",
        "Chaos Engineering",
        "Benchmarks",
        "Audit Logs",
        "Jobs & Execution History",
        "Settings",
    ]:
        btn = next(b for b in at.sidebar.button if b.label == page_name)
        btn.click().run()
        assert not at.exception, f"Exception on page {page_name}: {at.exception}"
        if page_name == "Observability":
            assert len(at.get("vega_lite_chart")) >= 5

    # Sign out -> Sign in as Monitoring Observer -> verify restricted navigation
    sign_out = next(b for b in at.sidebar.button if b.label == "Sign Out")
    sign_out.click().run()
    assert not at.exception
    at.text_input[0].input("observer")
    at.text_input[1].input("CloudForgeObs#2026")
    at.button[0].click().run()
    assert not at.exception
    obs_nav = [b.label for b in at.sidebar.button]
    assert "Dashboard" in obs_nav
    assert "Observability" in obs_nav
    assert "Terraform IaC" not in obs_nav
    assert "Vault & Secrets" not in obs_nav
    assert "Settings" not in obs_nav
