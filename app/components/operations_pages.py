"""Benchmarks, Audit Logs, Jobs & Execution History, and Settings Pages for CloudForge-IaC."""

import pandas as pd
import streamlit as st

from app.ui.components import (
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


def render_benchmarks_page(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
    perms: frozenset,
) -> None:
    render_page_header(
        "Technical Benchmarks & SLA Audit",
        "Run on-demand SLA verification suites separating empirical measurements from hypothetical business estimates.",
    )

    c1, _ = st.columns([1.6, 3.5])
    with c1:
        if st.button(
            "Run SLA Benchmark Suite",
            type="primary",
            icon=":material/speed:",
            disabled=("benchmark:run" not in perms),
            width="stretch",
            key="btn_run_bench_ondemand",
        ):
            try:
                with st.spinner("Executing isolated benchmark suite..."):
                    res = service.run_benchmarks(session_token, environment)
                st.session_state["latest_benchmark_result"] = res
                set_flash("On-demand SLA benchmark suite completed.")
                st.rerun()
            except CloudForgeError as exc:
                render_error_banner(exc)

    res = st.session_state.get("latest_benchmark_result")
    if res is None:
        try:
            res = service.get_latest_benchmarks(session_token)
        except CloudForgeError as exc:
            render_error_banner(exc)
            return

    if not res:
        render_empty_state(
            "No Benchmark Results Recorded",
            "Benchmarks no longer run automatically on page load. Click 'Run SLA Benchmark Suite' to execute on demand.",
        )
        return

    tech_env = res["technical_benchmarks"]
    hyp_env = res["hypothetical_business_claim"]
    bench = tech_env["data"]
    hyp = hyp_env["data"]

    render_provenance_bar(tech_env, extra_note="Isolated benchmark verification")
    rows = [
        {
            "Benchmark": "Single-Command Terraform Apply",
            "Target SLA": bench["terraform_apply"]["target_sla"],
            "Measured": f"{bench['terraform_apply']['measured_duration_seconds']}s",
            "Passed": bench["terraform_apply"]["passed"],
            "Provenance": tech_env["provenance"],
        },
        {
            "Benchmark": "HashiCorp Vault Dynamic Lease",
            "Target SLA": bench["vault_secret_lease"]["target_sla"],
            "Measured": f"{bench['vault_secret_lease']['measured_duration_seconds']}s",
            "Passed": bench["vault_secret_lease"]["passed"],
            "Provenance": tech_env["provenance"],
        },
        {
            "Benchmark": "Multi-AZ Chaos Failover (RTO)",
            "Target SLA": bench["chaos_failover_recovery"]["target_sla"],
            "Measured": f"{bench['chaos_failover_recovery']['measured_recovery_seconds']}s (RPO: {bench['chaos_failover_recovery']['rpo_achieved']})",
            "Passed": bench["chaos_failover_recovery"]["passed"],
            "Provenance": tech_env["provenance"],
        },
    ]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    st.markdown("#### Hypothetical Business Estimates")
    render_provenance_bar(hyp_env)
    st.info(f"**Estimate:** {hyp['claim']} — **Foundation:** {hyp['empirical_foundation']}")


def render_audit_logs_page(
    service: CloudForgePlatformService,
    session_token: str,
) -> None:
    render_page_header(
        "Audit Logs & Compliance Trail",
        "Inspect tamper-evident, hash-chained platform security and operations events with secret redaction and CSV export.",
    )

    fc1, fc2, fc3, fc4 = st.columns([1.2, 1.2, 1.4, 1.2])
    with fc1:
        domain_f = st.selectbox("Domain", ["ALL", "auth", "terraform", "helm", "k8s", "vault", "monitoring", "chaos", "users", "config", "persistence"])
    with fc2:
        outcome_f = st.selectbox("Outcome", ["ALL", "SUCCESS", "DENIED", "FAILED"])
    with fc3:
        actor_f = st.text_input("Actor Filter", placeholder="username...")
    with fc4:
        st.write("")
        if st.button("Verify Hash Chain", width="stretch", key="btn_verify_chain"):
            try:
                chk = service.verify_audit_chain(session_token)
                if chk["chain_valid"]:
                    st.success(f"Hash chain intact across {chk['checked_events']} event(s).")
                else:
                    st.error(f"Chain break detected at event {chk['broken_event_id']}!")
            except CloudForgeError as exc:
                render_error_banner(exc)

    try:
        res = service.query_audit_events(session_token, domain=domain_f, outcome=outcome_f, actor_filter=actor_f)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    if res["events"]:
        st.download_button(
            "Export Filtered Audit CSV",
            data=res["csv_bytes"],
            file_name="cloudforge_audit_events.csv",
            mime="text/csv",
        )
        df = pd.DataFrame(res["events"])[
            ["timestamp", "actor_username", "actor_role", "domain", "action", "outcome", "resource_id", "provenance", "details_json"]
        ]
        st.dataframe(df, width="stretch", hide_index=True, height=440)
    else:
        render_empty_state("No Matching Audit Events", "Adjust filters or perform platform operations to generate audit records.")


def render_jobs_history_page(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
) -> None:
    render_page_header(
        "Jobs & Execution History",
        "Track background job execution state, active concurrency locks, and historical Terraform and Helm deployments.",
    )

    try:
        jl = service.list_jobs_and_locks(session_token)
        tf_hist = service.get_terraform_history(session_token, environment)["data"]["history"]
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    jobs = jl["jobs"]
    locks = jl["locks"]
    running = sum(1 for j in jobs if j["status"] == "RUNNING")
    failed = sum(1 for j in jobs if j["status"] in ("FAILED", "INTERRUPTED"))

    render_kpi_row([
        {"label": "Total Jobs", "value": str(len(jobs)), "subtext": "Tracked executions"},
        {"label": "Running Jobs", "value": str(running), "subtext": f"Active Locks: {len(locks)}"},
        {"label": "Failed / Interrupted", "value": str(failed), "subtext": "Crash recovery active"},
        {"label": "Terraform Runs", "value": str(len(tf_hist)), "subtext": f"Env: {environment}"},
    ])

    tab_jobs, tab_locks, tab_tf = st.tabs(["Background Jobs", "Operation Locks", "Terraform History"])
    with tab_jobs:
        if jobs:
            st.dataframe(
                pd.DataFrame(jobs)[["id", "created_at", "job_type", "status", "progress_pct", "actor", "worker_host", "owner_pid", "error_message"]],
                width="stretch",
                hide_index=True,
            )
            cancellable = [j for j in jobs if j["status"] in ("PENDING", "RUNNING", "CANCEL_REQUESTED", "RETRY_PENDING")]
            retryable = [j for j in jobs if j["status"] in ("FAILED", "INTERRUPTED")]
            jc1, jc2 = st.columns(2, gap="medium")
            with jc1:
                if cancellable:
                    sel_cancel = st.selectbox(
                        "Running / Queued Job",
                        [j["id"] for j in cancellable],
                        format_func=lambda jid: next(f"{j['job_type']} ({j['id'][:8]}) · {j['status']}" for j in cancellable if j["id"] == jid),
                        key="sel_cancel_job",
                    )
                    if st.button("Cancel Selected Job", width="stretch", key="btn_cancel_job"):
                        try:
                            service.cancel_job(session_token, sel_cancel)
                            set_flash(f"Cancellation requested for job {sel_cancel[:8]}.")
                            st.rerun()
                        except CloudForgeError as exc:
                            render_error_banner(exc)
            with jc2:
                if retryable:
                    sel_retry = st.selectbox(
                        "Failed / Interrupted Job",
                        [j["id"] for j in retryable],
                        format_func=lambda jid: next(f"{j['job_type']} ({j['id'][:8]}) · {j['status']}" for j in retryable if j["id"] == jid),
                        key="sel_retry_job",
                    )
                    if st.button("Retry Selected Job", width="stretch", key="btn_retry_job"):
                        try:
                            res_r = service.retry_job(session_token, sel_retry)
                            set_flash(f"Retry queued as job {res_r['new_job_id'][:8]}.")
                            st.rerun()
                        except CloudForgeError as exc:
                            render_error_banner(exc)
            with st.expander("Inspect Selected Job Details & Execution Logs"):
                sel_inspect = st.selectbox(
                    "Job",
                    [j["id"] for j in jobs],
                    format_func=lambda jid: next(f"{j['job_type']} ({j['id'][:8]}) · {j['status']}" for j in jobs if j["id"] == jid),
                    key="sel_inspect_job",
                )
                try:
                    jdetail = service.get_job(session_token, sel_inspect)
                    st.json({
                        "id": jdetail["id"],
                        "job_type": jdetail["job_type"],
                        "status": jdetail["status"],
                        "progress_pct": jdetail["progress_pct"],
                        "worker_host": jdetail["worker_host"],
                        "owner_pid": jdetail["owner_pid"],
                        "error_message": jdetail["error_message"],
                        "result_json": jdetail["result_json"],
                    })
                except CloudForgeError as exc:
                    render_error_banner(exc)
        else:
            render_empty_state("No Jobs Recorded", "Terraform applies, Helm deployments, chaos runs, and benchmarks appear here.")

    with tab_locks:
        if locks:
            st.dataframe(pd.DataFrame(locks), width="stretch", hide_index=True)
        else:
            render_empty_state("No Active Operation Locks", "Locks are held only during active Terraform, Helm, or Chaos executions.")

    with tab_tf:
        if tf_hist:
            st.dataframe(pd.DataFrame(tf_hist), width="stretch", hide_index=True)
        else:
            render_empty_state("No Terraform Runs", f"No Terraform executions logged for '{environment}'.")


def render_settings_page(
    service: CloudForgePlatformService,
    session_token: str,
    perms: frozenset,
) -> None:
    render_page_header(
        "Platform Settings & Administration",
        "Manage integration adapter modes, inspect masked configuration, administer RBAC users, and verify SQLite database integrity.",
    )

    tab_adapters, tab_cfg, tab_users, tab_db = st.tabs([
        "Adapter Modes & Probes",
        "Environment Configuration",
        "Users & RBAC",
        "Database Maintenance",
    ])

    with tab_adapters:
        try:
            conn_res = service.test_all_connections(session_token)
            render_integration_strip(conn_res["probes"])
        except CloudForgeError as exc:
            render_error_banner(exc)

        if "config:manage" in perms:
            st.markdown("#### Adapter Execution Modes")
            with st.form("adapter_modes_form", border=True):
                c1, c2, c3, c4 = st.columns(4)
                modes_curr = {k: v["mode"] for k, v in conn_res["probes"].items() if k in {"terraform", "vault", "prometheus"}}
                k8s_curr = conn_res["probes"]["kubernetes"]["mode"]
                with c1:
                    m_tf = st.selectbox("Terraform", ["local_simulated", "live"], index=0 if modes_curr.get("terraform") == "local_simulated" else 1)
                with c2:
                    m_k8s = st.selectbox("Kubernetes & Helm", ["local_simulated", "live"], index=0 if k8s_curr == "local_simulated" else 1)
                with c3:
                    m_vlt = st.selectbox("Vault", ["local_simulated", "live"], index=0 if modes_curr.get("vault") == "local_simulated" else 1)
                with c4:
                    m_prom = st.selectbox("Prometheus", ["local_simulated", "live"], index=0 if modes_curr.get("prometheus") == "local_simulated" else 1)
                if st.form_submit_button("Save Adapter Modes", type="primary"):
                    try:
                        service.set_adapter_modes(session_token, {"terraform": m_tf, "k8s_helm": m_k8s, "vault": m_vlt, "prometheus": m_prom})
                        set_flash("Adapter execution modes updated.")
                        st.rerun()
                    except CloudForgeError as exc:
                        render_error_banner(exc)

        with st.expander("Registered Adapter Capabilities (IntegrationRegistry)"):
            try:
                caps_map = service.get_integration_capabilities(session_token)
                cap_rows = [
                    {
                        "Integration": name,
                        "Operation": c["operation"],
                        "Permission": c["required_permission"],
                        "Mutating": c["mutating"],
                        "Requires Approval": c["requires_approval"],
                        "JobService": c["uses_job_service"],
                    }
                    for name, caps in caps_map.items()
                    for c in caps
                ]
                st.dataframe(pd.DataFrame(cap_rows), width="stretch", hide_index=True)
            except CloudForgeError as exc:
                render_error_banner(exc)

    with tab_cfg:
        try:
            cfg = service.get_effective_config(session_token)
            for w in cfg["warnings"]:
                st.warning(w)
            st.markdown("#### Validated Runtime Configuration (`ConfigService`)")
            rt_rows = [{"Setting": k, "Value": str(v)} for k, v in cfg.get("runtime_settings", {}).items()]
            if rt_rows:
                st.dataframe(pd.DataFrame(rt_rows), width="stretch", hide_index=True)
            st.markdown("#### Persisted System Configuration (`system_configs`)")
            cfg_rows = [{"Key": k, "Value": v["value"], "Category": v["category"], "Masked": v["is_secret"]} for k, v in cfg["configs"].items()]
            st.dataframe(pd.DataFrame(cfg_rows), width="stretch", hide_index=True)
        except CloudForgeError as exc:
            render_error_banner(exc)

    with tab_users:
        try:
            u_data = service.user_admin.list_users_and_roles(session_token)
            st.markdown("#### Registered Users")
            st.dataframe(pd.DataFrame(u_data["users"]), width="stretch", hide_index=True)

            if "users:manage" in perms:
                uc1, uc2 = st.columns(2, gap="medium")
                with uc1:
                    st.markdown("#### Provision or Update User")
                    with st.form("user_create_form", border=True):
                        uname = st.text_input("Username (3-32 lowercase chars)")
                        email = st.text_input("Email")
                        pw = st.text_input("Initial Password (min 12 chars)", type="password")
                        role_sel = st.selectbox("Persona Role", [r["name"] for r in u_data["roles"]])
                        if st.form_submit_button("Save User", type="primary"):
                            try:
                                service.user_admin.create_or_update_user(session_token, uname, email, pw, role_sel)
                                set_flash(f"User '{uname}' saved under role '{role_sel}'.")
                                st.rerun()
                            except CloudForgeError as exc:
                                render_error_banner(exc)
                with uc2:
                    st.markdown("#### Account Status Actions")
                    target_u = st.selectbox("Target User", [u["id"] for u in u_data["users"]], format_func=lambda x: next(u["username"] for u in u_data["users"] if u["id"] == x))
                    b1, b2 = st.columns(2)
                    with b1:
                        if st.button("Deactivate Account", width="stretch", key="btn_deact_user"):
                            try:
                                service.user_admin.update_account_status(session_token, target_u, "deactivate")
                                set_flash("Account deactivated and sessions revoked.", level="warning")
                                st.rerun()
                            except CloudForgeError as exc:
                                render_error_banner(exc)
                    with b2:
                        if st.button("Activate Account", width="stretch", key="btn_act_user"):
                            try:
                                service.user_admin.update_account_status(session_token, target_u, "activate")
                                set_flash("Account activated.")
                                st.rerun()
                            except CloudForgeError as exc:
                                render_error_banner(exc)

            with st.expander("Role-Permission Matrix"):
                st.dataframe(pd.DataFrame(u_data["role_matrix"]), width="stretch", hide_index=True)
        except CloudForgeError as exc:
            render_error_banner(exc)

    with tab_db:
        st.markdown("#### SQLite WAL Database Integrity & Retention")
        st.caption("Single-host SQLite WAL boundary. Online backups strictly exclude binary `.tfplan` artifacts and the external Transit KEK.")
        if "system:maintain" in perms:
            try:
                mig = service.get_migration_status(session_token)
                st.caption(f"Schema Version: `{mig['current_version']}` · Applied Migrations: `{', '.join(mig['applied_versions'])}`")
            except CloudForgeError as exc:
                render_error_banner(exc)
        if st.button("Run Integrity Check, Backup & Retention", type="primary", disabled=("system:maintain" not in perms), key="btn_db_maint"):
            try:
                m_res = service.run_db_maintenance(session_token)
                st.success(f"Integrity: {m_res['integrity']} · Backup: `{m_res['backup_path']}`")
                st.json(m_res)
            except CloudForgeError as exc:
                render_error_banner(exc)
