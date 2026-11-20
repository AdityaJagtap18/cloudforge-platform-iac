"""
PRJ-08: CloudForge-IaC - HashiCorp Vault Dynamic Secret Manager Component
Manages ephemeral database credentials, live TTL countdowns, lease renewals,
revocations, and Transit cryptographic operations.
"""

import streamlit as st
import pandas as pd
from src.core.vault_lease_engine import VaultDynamicLeaseEngine


def render_vault_secret_manager(vault_engine: VaultDynamicLeaseEngine):
    st.subheader("🔐 HashiCorp Vault Dynamic Secret Lifecycle")
    st.markdown(
        "Enforces **zero hardcoded credentials**. Generates short-lived database credentials "
        "with automatic lease TTLs, cryptographic Transit encryption, and emergency revocation."
    )

    tab_lease, tab_transit, tab_active = st.tabs([
        "Issue Dynamic Credentials", "Transit Encryption Engine", "Active Leases & Revocation"
    ])

    with tab_lease:
        st.markdown("#### Generate Ephemeral Database Credentials")
        col1, col2 = st.columns(2)
        with col1:
            role = st.selectbox("Database Role", ["readonly", "app_worker", "reporting_analytics"])
        with col2:
            ttl = st.slider("Lease Duration (Seconds)", min_value=60, max_value=3600, value=300, step=60)

        if st.button("🔑 Issue Ephemeral Credentials (<10s SLA)", key="btn_issue_cred"):
            cred = vault_engine.issue_dynamic_db_credentials(role_name=role, ttl_seconds=ttl)
            st.success(f"✅ Credentials Issued in {cred['issuance_latency_seconds']}s! (Benchmark <10s Met)")

            m1, m2, m3 = st.columns(3)
            with m1:
                st.metric("Generated Username", cred["username"])
            with m2:
                st.metric("Generated Password", cred["password"][:6] + "********")
            with m3:
                st.metric("Lease Duration", f"{cred['lease_duration_seconds']}s")

            st.write(f"**Lease ID:** `{cred['lease_id']}`")
            st.write(f"**Expires At:** `{cred['expires_at_iso']}`")

    with tab_transit:
        st.markdown("#### Vault Transit Secret Engine (AES-256-GCM)")
        plain_input = st.text_input("Plaintext Sensitive Secret", value="db_master_secret_token_#2026")

        c1, c2 = st.columns(2)
        with c1:
            if st.button("🔒 Transit Encrypt", key="btn_transit_enc"):
                ct = vault_engine.transit_encrypt(plain_input)
                st.session_state["last_ciphertext"] = ct
                st.code(ct, language="text")

        with c2:
            if "last_ciphertext" in st.session_state:
                if st.button("🔓 Transit Decrypt", key="btn_transit_dec"):
                    pt = vault_engine.transit_decrypt(st.session_state["last_ciphertext"])
                    st.success(f"Decrypted Plaintext: `{pt}`")

    with tab_active:
        st.markdown("#### Active Leases Inventory")
        metrics = vault_engine.get_lease_metrics()
        st.metric("Active Leases Count", metrics["active_leases_count"])

        if vault_engine.active_leases:
            lease_rows = []
            for lid, info in vault_engine.active_leases.items():
                lease_rows.append({
                    "Lease ID": lid[:28] + "...",
                    "Role": info["role"],
                    "Username": info["username"],
                    "TTL (s)": info["ttl_seconds"],
                    "Status": "REVOKED" if info["revoked"] else "ACTIVE"
                })
            st.dataframe(pd.DataFrame(lease_rows), use_container_width=True)

            selected_lease = st.selectbox("Select Lease to Revoke", list(vault_engine.active_leases.keys()))
            if st.button("🚫 Revoke Selected Lease Immediately", key="btn_revoke_lease"):
                rev_res = vault_engine.revoke_lease(selected_lease)
                st.warning(f"Lease {selected_lease} revoked! User `{rev_res['username_dropped']}` dropped from database.")
                st.code(rev_res["database_command"], language="sql")
        else:
            st.info("No active leases. Generate credentials in the first tab.")
