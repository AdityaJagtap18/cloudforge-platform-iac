"""Redesigned Terraform IaC Workspace for CloudForge-IaC."""

import pandas as pd
import streamlit as st

from app.ui.components import (
    confirm_destructive_dialog,
    render_empty_state,
    render_error_banner,
    render_kpi_row,
    render_page_header,
    render_provenance_bar,
    set_flash,
)
from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import CloudForgeError


def render_terraform_dashboard(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
    perms: frozenset,
) -> None:
    render_page_header(
        "Terraform Infrastructure as Code",
        "Validate HCL manifests, generate hash-verified execution plans, approve applies, reconcile drift, and inspect state history.",
    )

    try:
        val_env = service.validate_terraform(session_token, environment)
        hist_env = service.get_terraform_history(session_token, environment)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    val = val_env["data"]
    hist = hist_env["data"]
    state_meta = hist["state_metadata"]

    render_provenance_bar(val_env, extra_note=f"Environment: {environment}")

    # Operational summary
    render_kpi_row([
        {"label": "Providers", "value": str(len(val["providers_configured"])), "subtext": ", ".join(val["providers_configured"])},
        {"label": "Modules", "value": str(len(val["modules_configured"])), "subtext": ", ".join(val["modules_configured"])},
        {"label": "Variables / Outputs", "value": f"{len(val['variables_configured'])} / {len(val['outputs_configured'])}", "subtext": "variables.tf & outputs.tf"},
        {"label": "HCL Validation", "value": "VALID" if val["hcl_syntax_valid"] else "INVALID", "subtext": f"{len(val['diagnostics'])} diagnostic(s)", "provenance": val_env["provenance"]},
        {"label": "State Serial", "value": f"#{state_meta['serial']}" if state_meta else "Not Initialized", "subtext": f"{state_meta['resource_count']} resources" if state_meta else "0 resources"},
    ])

    if not val["hcl_syntax_valid"]:
        st.error("HCL validation diagnostics: " + "; ".join(val["diagnostics"]))

    tab_plan, tab_state, tab_drift, tab_danger = st.tabs([
        "Plan & Apply Workflow",
        "State & Deployment History",
        "Drift Detection",
        "Destroy & Danger Zone",
    ])

    with tab_plan:
        col_cfg, col_review = st.columns([1.0, 1.5], gap="medium")

        with col_cfg:
            st.markdown("#### 1. Configure & Generate Plan")
            with st.form("tf_plan_form", border=True):
                target_env = st.selectbox(
                    "Target Environment",
                    ["local", "staging", "production"],
                    index=["local", "staging", "production"].index(environment),
                )
                node_count = st.slider("Worker Node Count", min_value=1, max_value=10, value=3)
                can_plan = "terraform:plan" in perms
                submitted = st.form_submit_button(
                    "Generate Execution Plan",
                    type="primary",
                    disabled=not can_plan,
                    width="stretch",
                )
            if submitted:
                try:
                    with st.spinner("Generating Terraform plan..."):
                        plan_env = service.plan_terraform(session_token, environment=target_env, node_count=node_count)
                    st.session_state["active_tf_plan"] = plan_env["data"]
                    st.session_state["active_tf_plan_prov"] = plan_env["provenance"]
                    set_flash(f"Generated plan {plan_env['data']['plan_id']} ({plan_env['data']['total_resources_to_add']} add, {plan_env['data']['total_resources_to_change']} change).")
                    st.rerun()
                except CloudForgeError as exc:
                    render_error_banner(exc)

        with col_review:
            st.markdown("#### 2. Review & Approve Execution Plan")
            active_plan = st.session_state.get("active_tf_plan")
            if active_plan and active_plan.get("environment") == environment:
                st.info(
                    f"**Plan ID:** `{active_plan['plan_id']}` · **Base Serial:** `#{active_plan['base_serial']}` · "
                    f"**Diff:** +{active_plan['total_resources_to_add']} add / ~{active_plan['total_resources_to_change']} change / -{active_plan['total_resources_to_destroy']} destroy"
                )
                st.dataframe(pd.DataFrame(active_plan["planned_resources"]), width="stretch", hide_index=True)

                can_apply = "terraform:apply" in perms
                if st.button(
                    "Review & Apply Plan",
                    type="primary",
                    icon=":material/play_arrow:",
                    disabled=not can_apply,
                    key="btn_open_apply_dialog",
                ):
                    def _do_apply() -> None:
                        res = service.apply_terraform(session_token, plan_id=active_plan["plan_id"], confirm=True)
                        st.session_state.pop("active_tf_plan", None)
                        set_flash(
                            f"Apply succeeded: {res['data']['resources_applied_count']} resources applied in {res['data']['apply_duration_seconds']}s (Serial #{res['data']['serial']})."
                        )

                    confirm_destructive_dialog(
                        f"Approve Terraform Apply ({active_plan['plan_id']})",
                        f"Apply {active_plan['total_resources_to_add']} additions and {active_plan['total_resources_to_change']} updates to '{active_plan['environment']}'?",
                        require_typed_text=None,
                        on_confirm=_do_apply,
                    )
            else:
                render_empty_state(
                    "No Active Plan Selected",
                    "Generate an execution plan on the left to review resource diffs before approving apply.",
                )

    with tab_state:
        if state_meta and state_meta["resource_count"] > 0:
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("#### State Metadata")
                st.json({
                    "environment": state_meta["environment"],
                    "backend_type": state_meta["backend_type"],
                    "serial": state_meta["serial"],
                    "lineage": state_meta["lineage"],
                    "state_sha256": state_meta["state_sha256"],
                    "needs_reconciliation": state_meta["needs_reconciliation"],
                    "last_synced_at": state_meta["last_synced_at"],
                })
            with c2:
                st.markdown("#### Sanitized Outputs")
                st.json(state_meta["sanitized_outputs"])

            st.markdown("#### Managed Resources")
            st.dataframe(pd.DataFrame(state_meta["resources"]), width="stretch", hide_index=True)
        else:
            render_empty_state("No Deployed State", f"No active Terraform state recorded for environment '{environment}'.")

        st.markdown("#### Execution History")
        if hist["history"]:
            st.dataframe(pd.DataFrame(hist["history"]), width="stretch", hide_index=True)
        else:
            render_empty_state("No Execution History", "Plan, apply, drift, and destroy executions will appear here.")

    with tab_drift:
        st.markdown("#### Infrastructure Drift Inspection")
        st.caption("Compare persisted/live state against declared HCL definitions.")
        dc1, dc2, dc3 = st.columns(3)
        with dc1:
            if st.button("Check Configuration Drift", type="primary", width="stretch", key="btn_check_drift"):
                try:
                    st.session_state["last_drift_res"] = service.check_drift(session_token, environment=environment, inject_sim_drift=False)
                except CloudForgeError as exc:
                    render_error_banner(exc)
        with dc2:
            if st.button("Simulate Out-of-Band Drift (Local Only)", width="stretch", key="btn_sim_drift", disabled=("terraform:apply" not in perms)):
                try:
                    st.session_state["last_drift_res"] = service.check_drift(session_token, environment=environment, inject_sim_drift=True)
                except CloudForgeError as exc:
                    render_error_banner(exc)
        with dc3:
            if st.button("Reconcile Drift", width="stretch", key="btn_reconcile_drift", disabled=("terraform:apply" not in perms)):
                try:
                    service.reconcile_drift(session_token, environment=environment)
                    st.session_state.pop("last_drift_res", None)
                    set_flash("Infrastructure drift reconciled cleanly.")
                    st.rerun()
                except CloudForgeError as exc:
                    render_error_banner(exc)

        drift_env = st.session_state.get("last_drift_res")
        if drift_env:
            d = drift_env["data"]
            if d["drift_detected"]:
                st.error(f"Drift detected in '{d['environment']}': {d['recommended_action']}")
                st.dataframe(pd.DataFrame(d["drifted_resources"]), width="stretch", hide_index=True)
            else:
                st.success(f"{d['reconciliation_status']} ({drift_env['provenance']})")

    with tab_danger:
        st.markdown("#### Controlled Infrastructure Destroy")
        st.warning(
            "Destroying Terraform infrastructure removes managed namespaces, ResourceQuotas, and Vault mount state for the selected environment. "
            "Restricted strictly to Platform Administrators with typed environment confirmation."
        )
        can_destroy = "terraform:destroy" in perms
        if st.button(
            f"Destroy '{environment}' Infrastructure",
            disabled=not can_destroy,
            icon=":material/delete_forever:",
            key="btn_open_destroy_dialog",
            help="Restricted to Platform Administrator." if not can_destroy else "Requires typed confirmation.",
        ):
            def _do_destroy() -> None:
                res = service.destroy_terraform(session_token, environment=environment, confirm_env_text=environment)
                st.session_state.pop("active_tf_plan", None)
                set_flash(f"Destroyed {res['data']['destroyed_count']} resources in '{environment}'.", level="warning")

            confirm_destructive_dialog(
                f"Destroy Terraform Infrastructure ({environment})",
                f"All managed resources in '{environment}' will be destroyed and pending plans marked SUPERSEDED.",
                require_typed_text=environment,
                on_confirm=_do_destroy,
            )
