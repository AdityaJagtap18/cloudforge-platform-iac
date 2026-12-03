"""Redesigned HashiCorp Vault & Secrets Lifecycle Workspace for CloudForge-IaC."""

import json
import pandas as pd
import streamlit as st

from app.ui.components import (
    confirm_destructive_dialog,
    render_empty_state,
    render_error_banner,
    render_kpi_row,
    render_log_viewer,
    render_page_header,
    render_provenance_bar,
    set_flash,
)
from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import CloudForgeError


def render_vault_secret_manager(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
    perms: frozenset,
    actor_role: str,
) -> None:
    render_page_header(
        "Vault & Secrets Management",
        "Issue ephemeral database credentials, manage lease renewals and revocations, perform AES-256-GCM Transit cryptography, and configure role policies.",
    )

    try:
        v_env = service.get_vault_status(session_token)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    v = v_env["data"]
    render_provenance_bar(v_env, extra_note=f"Vault Address: {v['vault_addr']}")

    if v.get("unseal_notice"):
        st.error(v["unseal_notice"])

    render_kpi_row([
        {"label": "Seal Status", "value": "SEALED" if v["sealed"] else "UNSEALED", "subtext": f"HA: {v['ha_mode']}", "provenance": v_env["provenance"]},
        {"label": "Active Leases", "value": str(v["active_leases_count"]), "subtext": f"Pending Revoke: {v['pending_revocations_count']}"},
        {"label": "Transit Key Version", "value": f"v{v['active_transit_key_version']}", "subtext": "AES-256-GCM"},
        {"label": "Mounted Engines", "value": str(len(v["mounts"])), "subtext": "kv-v2, transit, database"},
    ])

    subview = st.segmented_control(
        "Vault Workspace",
        [
            "Issue Dynamic Credentials",
            "Leases, Renewal & Revocation",
            "Transit Cryptography",
            "Policies & Roles",
        ],
        default="Issue Dynamic Credentials",
        key="vault_subview_ctrl",
        label_visibility="collapsed",
    ) or "Issue Dynamic Credentials"

    if subview == "Issue Dynamic Credentials":
        st.markdown("#### Generate Ephemeral Database Credentials")
        allowed_roles = ["readonly", "app_worker"]
        if "vault:lease:issue_privileged" in perms:
            allowed_roles.append("reporting_analytics")
        can_issue = "vault:lease:issue_basic" in perms or "vault:lease:issue_privileged" in perms

        with st.form("vault_issue_form", border=True):
            c1, c2 = st.columns(2)
            with c1:
                role = st.selectbox("Database Role", allowed_roles)
            with c2:
                max_slider = 900 if actor_role == "Developer" else 3600
                ttl = st.slider("Lease Duration (Seconds)", 60, max_slider, min(300, max_slider), 60)
            submitted = st.form_submit_button("Issue Ephemeral Credentials", type="primary", disabled=not can_issue)

        if submitted:
            try:
                cred_env = service.issue_db_credential(session_token, role_name=role, ttl_seconds=int(ttl))
                st.session_state["ephemeral_issued_cred"] = cred_env["data"]
                st.session_state["ephemeral_issued_prov"] = cred_env["provenance"]
                set_flash(f"Issued lease {cred_env['data']['lease_id']}.")
                st.rerun()
            except CloudForgeError as exc:
                render_error_banner(exc)

        eph = st.session_state.get("ephemeral_issued_cred")
        if eph:
            st.warning("One-Time Secret Display: Copy the password now. It is never persisted to SQLite or audit logs.")
            render_kpi_row([
                {"label": "Username", "value": eph["username"], "subtext": f"TTL: {eph['lease_duration_seconds']}s"},
                {"label": "One-Time Password", "value": eph["password"], "subtext": f"Expires: {eph['expires_at_iso']}"},
                {"label": "Lease ID", "value": eph["lease_id"], "subtext": st.session_state.get("ephemeral_issued_prov", "")},
            ])
            if st.button("Clear Secret From View", key="btn_clear_eph_secret"):
                st.session_state.pop("ephemeral_issued_cred", None)
                st.session_state.pop("ephemeral_issued_prov", None)
                st.rerun()

    elif subview == "Leases, Renewal & Revocation":
        # Auto-clear one-time secret when navigating to lease management if not explicitly kept
        lc1, lc2, _ = st.columns([1.4, 1.4, 2.5])
        with lc1:
            status_filter = st.selectbox(
                "Status Filter",
                ["ALL", "ACTIVE", "REVOCATION_PENDING", "EXPIRED", "REVOKED", "REVOCATION_FAILED"],
                key="vault_lease_filter",
            )
        with lc2:
            st.write("")
            if st.button("Run Expiry Reaper", disabled=("vault:lease:revoke_any" not in perms), key="btn_run_reaper"):
                try:
                    sw = service.sweep_expired_leases(session_token)
                    set_flash(f"Reaper sweep completed ({sw['expired_count']} newly expired).")
                    st.rerun()
                except CloudForgeError as exc:
                    render_error_banner(exc)

        try:
            leases_env = service.list_vault_leases(session_token, status_filter=status_filter)
            leases_data = leases_env["data"]
        except CloudForgeError as exc:
            render_error_banner(exc)
            leases_data = {"leases": [], "active_count": 0, "pending_revocations_count": 0}

        if leases_data["leases"]:
            st.dataframe(pd.DataFrame(leases_data["leases"]), width="stretch", hide_index=True)

            active_only = [l for l in leases_data["leases"] if l["status"] == "ACTIVE"]
            if active_only:
                st.markdown("#### Manage Active Lease")
                sel_lease = st.selectbox("Select Active Lease", [l["lease_id"] for l in active_only], key="sel_manage_lease")
                mc1, mc2 = st.columns(2)
                with mc1:
                    inc = st.number_input("Renewal Increment (Seconds)", min_value=60, max_value=3600, value=300, step=60)
                    if st.button("Renew Selected Lease", type="primary", key="btn_renew_lease"):
                        try:
                            st.session_state.pop("ephemeral_issued_cred", None)
                            rn = service.renew_vault_lease(session_token, sel_lease, int(inc))
                            set_flash(f"Lease renewed; new TTL {rn['data']['new_ttl_seconds']}s.")
                            st.rerun()
                        except CloudForgeError as exc:
                            render_error_banner(exc)
                with mc2:
                    st.write("")
                    if st.button("Revoke Selected Lease", key="btn_revoke_lease"):
                        def _do_revoke() -> None:
                            st.session_state.pop("ephemeral_issued_cred", None)
                            rv = service.revoke_vault_lease(session_token, sel_lease)
                            st.session_state["last_revocation_result"] = rv
                            lvl = "warning" if rv["data"]["status"] == "REVOCATION_PENDING" else "success"
                            set_flash(f"Lease {sel_lease} status: {rv['data']['status']}.", level=lvl)

                        confirm_destructive_dialog(
                            "Revoke Database Lease",
                            f"Immediately revoke dynamic credentials for lease '{sel_lease}'?",
                            require_typed_text=None,
                            on_confirm=_do_revoke,
                        )
            else:
                st.info("No ACTIVE leases currently available for renewal or revocation.")
        else:
            render_empty_state("No Vault Leases", "Issue ephemeral database credentials in the first tab to track leases here.")

        last_rev = st.session_state.get("last_revocation_result")
        if last_rev and last_rev["data"].get("simulated_sql_preview"):
            render_log_viewer(
                last_rev["data"]["simulated_sql_preview"],
                language="sql",
                title=f"Revocation SQL Preview ({last_rev['provenance']})",
            )

    elif subview == "Transit Cryptography":
        st.markdown("#### Transit Encryption Engine (AES-256-GCM)")
        tc1, tc2 = st.columns(2, gap="medium")
        with tc1:
            with st.form("transit_enc_form", border=True):
                plain_input = st.text_area("Plaintext Secret Payload", value="db_connection_secret_2026", height=90)
                enc_sub = st.form_submit_button("Encrypt Payload", type="primary", disabled=("vault:transit:encrypt" not in perms), width="stretch")
            if enc_sub:
                try:
                    st.session_state.pop("ephemeral_issued_cred", None)
                    ct_env = service.transit_encrypt(session_token, plain_input)
                    st.session_state["last_ciphertext"] = ct_env["data"]["ciphertext"]
                    set_flash(f"Encrypted with key version v{ct_env['data']['key_version']} ({ct_env['provenance']}).")
                except CloudForgeError as exc:
                    render_error_banner(exc)

            if "last_ciphertext" in st.session_state:
                render_log_viewer(st.session_state["last_ciphertext"], title="Latest Ciphertext Envelope")

        with tc2:
            with st.form("transit_dec_form", border=True):
                ct_input = st.text_area("Ciphertext Envelope (vault:vN:...)", value=st.session_state.get("last_ciphertext", ""), height=90)
                dec_sub = st.form_submit_button(
                    "Decrypt Ciphertext",
                    disabled=("vault:transit:decrypt" not in perms),
                    width="stretch",
                )
            if dec_sub:
                try:
                    dec_env = service.transit_decrypt(session_token, ct_input)
                    st.success(f"Tag verified (key v{dec_env['data']['key_version']}, {dec_env['provenance']}).")
                    st.code(dec_env["data"]["plaintext"], language="text")
                except CloudForgeError as exc:
                    render_error_banner(exc)

            st.markdown("#### Key Rotation")
            if st.button("Rotate Active Transit Key", disabled=("vault:transit:rotate" not in perms), key="btn_rotate_transit"):
                def _do_rotate() -> None:
                    rt = service.rotate_transit_key(session_token, "platform-data-key", confirm=True)
                    set_flash(f"Rotated 'platform-data-key' to v{rt['data']['new_version']}.")

                confirm_destructive_dialog(
                    "Rotate Transit Data Key",
                    "Creates a new active AES-256-GCM version while preserving prior versions for historical decryption.",
                    require_typed_text=None,
                    on_confirm=_do_rotate,
                )

    elif subview == "Policies & Roles":
        with st.expander("Vault Auth Method & Token Metadata (Redacted)"):
            try:
                tok_res = service.execute_adapter_operation(session_token, "vault", "auth_status")
                st.caption(f"Mode: `{tok_res['execution_mode']}` · Provenance: `{tok_res['provenance']}`")
                st.json(tok_res["data"])
            except CloudForgeError as exc:
                render_error_banner(exc)
        st.markdown("#### Configured Vault Access Policies")
        if v["policies"]:
            for pol in v["policies"]:
                with st.expander(f"{pol['name']} (Max TTL: {pol['max_ttl_seconds']}s)", expanded=True):
                    render_log_viewer(pol["policy_hcl"], language="hcl", title="ACL Policy HCL")
                    if "vault:policy:write" in perms:
                        with st.form(f"pol_form_{pol['name']}", border=True):
                            new_max = st.number_input("Max Lease TTL (s)", 60, 86400, int(pol["max_ttl_seconds"]))
                            roles_curr = json.loads(pol["allowed_db_roles_json"])
                            roles_sel = st.multiselect("Allowed DB Roles", ["readonly", "app_worker", "reporting_analytics"], default=roles_curr)
                            if st.form_submit_button("Update Policy"):
                                try:
                                    service.update_vault_policy(session_token, pol["name"], int(new_max), roles_sel)
                                    set_flash(f"Policy '{pol['name']}' updated.")
                                    st.rerun()
                                except CloudForgeError as exc:
                                    render_error_banner(exc)
        else:
            render_empty_state("No Vault Policies", "No Vault access policies found.")
