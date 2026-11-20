"""
Unit tests for VaultDynamicLeaseEngine.
"""

import pytest
from src.core.vault_lease_engine import VaultDynamicLeaseEngine


@pytest.fixture
def vault_engine():
    return VaultDynamicLeaseEngine(default_ttl_seconds=300)


def test_issue_dynamic_db_credentials(vault_engine):
    cred = vault_engine.issue_dynamic_db_credentials(role_name="readonly", ttl_seconds=300)
    assert "lease_id" in cred
    assert cred["lease_id"].startswith("database/creds/readonly/")
    assert cred["username"].startswith("v-readonly-")
    assert len(cred["password"]) > 10
    assert cred["lease_duration_seconds"] == 300
    assert cred["issuance_latency_seconds"] < 10.0  # <10s SLA
    assert cred["benchmark_met"] is True


def test_renew_lease(vault_engine):
    cred = vault_engine.issue_dynamic_db_credentials(role_name="analytics", ttl_seconds=100)
    lease_id = cred["lease_id"]

    renewed = vault_engine.renew_lease(lease_id, increment_seconds=200)
    assert renewed["renewed"] is True
    assert renewed["new_ttl_seconds"] == 300


def test_revoke_lease(vault_engine):
    cred = vault_engine.issue_dynamic_db_credentials(role_name="writer")
    lease_id = cred["lease_id"]

    revoked = vault_engine.revoke_lease(lease_id)
    assert revoked["status"] == "REVOKED"
    assert "DROP USER" in revoked["database_command"]

    # Renewing a revoked lease should fail
    with pytest.raises(ValueError):
        vault_engine.renew_lease(lease_id)


def test_transit_encrypt_decrypt(vault_engine):
    secret_text = "SuperSecretDatabaseMasterPassword!2026"
    ciphertext = vault_engine.transit_encrypt(secret_text)
    assert ciphertext.startswith("vault:v1:")
    assert ciphertext != secret_text

    decrypted = vault_engine.transit_decrypt(ciphertext)
    assert decrypted == secret_text


def test_get_lease_metrics(vault_engine):
    vault_engine.issue_dynamic_db_credentials()
    vault_engine.issue_dynamic_db_credentials()
    metrics = vault_engine.get_lease_metrics()
    assert metrics["active_leases_count"] >= 2
    assert metrics["zero_hardcoded_secrets"] is True
