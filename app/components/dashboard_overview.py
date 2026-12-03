"""Redesigned Operational Overview Dashboard for CloudForge-IaC."""

import pandas as pd
import streamlit as st

from app.ui.components import (
    badge_html,
    confirm_destructive_dialog,
    render_empty_state,
    render_error_banner,
    render_integration_strip,
    render_kpi_row,
    render_page_header,
    render_provenance_bar,
    set_flash,
)
from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import CloudForgeError


def render_dashboard_page(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
    perms: frozenset,
) -> None:
    render_page_header(
        "Operational Overview",
        "Real-time infrastructure inventory, deployment state, service connectivity, and recent platform activity.",
    )

    try:
        ov_env = service.get_dashboard_overview(session_token, environment)
        health_env = service.evaluate_health_report(session_token, environment)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    ov = ov_env["data"]
    health = health_env["data"]

    # Primary actions bar (sized so buttons remain readable even at ~900px viewport)
    act_c1, act_c2, act_c3, _ = st.columns([1.2, 1.4, 1.2, 0.2])
    with act_c1:
        if st.button("Refresh Overview", icon=":material/refresh:", width="stretch", key="dash_refresh"):
            st.rerun()
    with act_c2:
        can_deploy = "terraform:apply" in perms and "helm:deploy" in perms
        if st.button(
            "Deploy Full Platform",
            type="primary",
            icon=":material/rocket_launch:",
            disabled=not can_deploy,
            width="stretch",
            key="dash_full_deploy",
            help="Requires Platform Administrator or SRE Operator role." if not can_deploy else "Provision Terraform + Helm release.",
        ):
            def _do_deploy() -> None:
                res = service.run_full_deployment(session_token, environment=environment, node_count=3, confirm=True)
                set_flash(f"Full platform deployment '{res['data']['deployment_id'][:8]}' completed ({res['provenance']}).")

            confirm_destructive_dialog(
                "Deploy Full Platform",
                f"This will generate and apply Terraform infrastructure and deploy the Helm release into environment '{environment}'.",
                require_typed_text=None,
                on_confirm=_do_deploy,
            )
    with act_c3:
        if st.button("View System Jobs", icon=":material/work_history:", width="stretch", key="dash_goto_jobs"):
            st.session_state["nav_page"] = "Jobs & Execution History"
            st.rerun()

    render_provenance_bar(ov_env, extra_note=f"Environment: {environment} · Overall Health: {health['overall_status']}")

    # Operational Summary KPIs (no fabricated 100% claims, no clipping)
    apply_txt = f"{ov['last_apply_duration_s']}s" if ov["last_apply_duration_s"] is not None else "Not Applied"
    min_ttl_txt = f"Min TTL: {ov['min_lease_ttl_s']}s" if ov["min_lease_ttl_s"] is not None else "No active leases"
    rto_txt = f"{ov['last_chaos_rto_s']}s" if ov["last_chaos_rto_s"] is not None else "Not Tested"

    render_kpi_row([
        {
            "label": "IaC Resources",
            "value": str(ov["resources_count"]),
            "subtext": f"State Serial #{ov['tf_serial']} · Apply: {apply_txt}",
            "provenance": ov_env["provenance"],
        },
        {
            "label": "Helm Release",
            "value": ov["active_release"],
            "subtext": f"Status: {ov['release_status']}",
            "provenance": ov_env["provenance"],
        },
        {
            "label": "Kubernetes Cluster",
            "value": ov["cluster_status"],
            "subtext": f"{ov['cluster_nodes']} Worker Node(s)",
            "provenance": ov_env["provenance"],
        },
        {
            "label": "Vault Leases",
            "value": str(ov["active_leases_count"]),
            "subtext": min_ttl_txt,
            "provenance": ov_env["provenance"],
        },
        {
            "label": "Active Alerts",
            "value": str(ov["firing_alerts_count"]),
            "subtext": f"Running Jobs: {ov['running_jobs_count']}",
            "provenance": ov_env["provenance"],
        },
        {
            "label": "Last Chaos RTO",
            "value": rto_txt,
            "subtext": f"Outcome: {ov['last_chaos_status']}",
            "provenance": ov_env["provenance"],
        },
    ])

    # Operational Health & Service Connectivity
    st.markdown("#### Service Connectivity & Integration Status")
    render_integration_strip(ov["adapters"])

    # Infrastructure Overview & Health Checks + Recent Activity
    col_left, col_right = st.columns([1.05, 1.35], gap="medium")

    with col_left:
        st.markdown("#### Infrastructure Health Checks")
        checks = health["checks"]
        check_rows = [
            {"Check": "Terraform State Provisioned", "Status": "PASS" if checks["terraform_deployed"] else "NOT_DEPLOYED"},
            {"Check": "Configuration Drift Clean", "Status": "PASS" if checks["drift_clean"] else "DRIFT_DETECTED"},
            {"Check": "Kubernetes Cluster Ready", "Status": "PASS" if checks["kubernetes_ready"] else "NOT_DEPLOYED"},
            {"Check": "Zero Firing Alerts", "Status": "PASS" if checks["zero_firing_alerts"] else "FIRING"},
            {"Check": "Active Vault Leases", "Status": str(checks["active_vault_leases"])},
        ]
        st.dataframe(pd.DataFrame(check_rows), width="stretch", hide_index=True)

        st.markdown("#### Recent Terraform Executions")
        if ov["recent_terraform"]:
            df_tf = pd.DataFrame(ov["recent_terraform"])[
                ["created_at", "environment", "action", "status", "duration_seconds", "provenance"]
            ]
            st.dataframe(df_tf, width="stretch", hide_index=True)
        else:
            render_empty_state("No Terraform Executions", "Run a Terraform plan and apply to populate deployment history.")

    with col_right:
        st.markdown("#### Recent Platform Activity")
        if ov["recent_audit"]:
            df_act = pd.DataFrame(ov["recent_audit"])[
                ["timestamp", "actor_username", "domain", "action", "outcome", "resource_id"]
            ]
            st.dataframe(df_act, width="stretch", hide_index=True, height=340)
        else:
            render_empty_state("No Recorded Activity", "User actions, deployments, and secret operations appear here.")
