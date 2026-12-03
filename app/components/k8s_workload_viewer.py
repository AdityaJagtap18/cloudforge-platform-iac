"""Redesigned Kubernetes & Helm Workload Console for CloudForge-IaC."""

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


def render_k8s_workload_viewer(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
    perms: frozenset,
) -> None:
    render_page_header(
        "Kubernetes & Helm Workloads",
        "Inspect cluster namespaces and ResourceQuotas, manage Helm chart releases, tune HPA autoscaling, and monitor worker node health.",
    )

    try:
        cluster_env = service.get_k8s_cluster_status(session_token, environment)
        workloads_env = service.list_k8s_workloads(session_token, environment)
        helm_vals_env = service.get_helm_values(session_token, environment)
        events_env = service.get_cluster_events(session_token, environment)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    cluster = cluster_env["data"]
    workloads = workloads_env["data"]
    helm_vals = helm_vals_env["data"]
    active_rel = workloads["active_release"]

    render_provenance_bar(cluster_env, extra_note=f"Namespace: {cluster['namespace']}")

    quotas = cluster.get("quotas", {}) if cluster.get("deployed") else {}
    render_kpi_row([
        {"label": "Cluster Status", "value": cluster["status"], "subtext": cluster.get("api_endpoint", "Not provisioned"), "provenance": cluster_env["provenance"]},
        {"label": "Worker Nodes", "value": str(cluster.get("node_count", 0)), "subtext": f"CPU Quota: {quotas.get('requests.cpu', 'N/A')}"},
        {"label": "Active Release", "value": f"{active_rel['release_name']} r{active_rel['revision']}" if active_rel else "None", "subtext": f"Chart v{helm_vals['chart_version']}"},
        {"label": "Running Pods", "value": str(len([p for p in workloads["pods"] if p["phase"] == "Running"])), "subtext": f"Desired: {len(workloads['pods'])}"},
    ])

    if not cluster.get("deployed"):
        st.info(f"Namespace `cloudforge-{environment}` is not provisioned yet. Run Terraform Plan & Apply for '{environment}' first to deploy workloads.")

    tab_workloads, tab_helm, tab_hpa, tab_nodes, tab_events = st.tabs([
        "Workloads & Pods",
        "Helm Chart & Releases",
        "HPA Autoscaling",
        "Nodes & Eviction",
        "Cluster Events",
    ])

    with tab_workloads:
        f_col, _ = st.columns([1.2, 3.0])
        with f_col:
            pod_filter = st.selectbox("Pod Phase Filter", ["ALL", "Running", "Pending", "Failed"], key="k8s_pod_filter")
        try:
            filtered_w = service.list_k8s_workloads(session_token, environment, status_filter=pod_filter)["data"]
        except CloudForgeError as exc:
            render_error_banner(exc)
            filtered_w = workloads

        st.markdown("#### Deployments")
        if filtered_w["deployments"]:
            dep_rows = [
                {
                    "Deployment": d["name"],
                    "Namespace": d.get("namespace", f"cloudforge-{environment}"),
                    "Image": d.get("image", "-"),
                    "Ready / Desired": f"{d.get('ready_replicas', 0)} / {d.get('desired_replicas', 0)}",
                    "HPA Min-Max": f"{(d.get('autoscaling') or {}).get('minReplicas', '-')}-{(d.get('autoscaling') or {}).get('maxReplicas', '-')}",
                }
                for d in filtered_w["deployments"]
            ]
            st.dataframe(pd.DataFrame(dep_rows), width="stretch", hide_index=True)
            if "k8s:write" in perms:
                with st.form("k8s_scale_form", border=True):
                    sc1, sc2, sc3 = st.columns([2.0, 1.0, 1.2])
                    with sc1:
                        scale_dep = st.selectbox(
                            "Deployment",
                            [d["name"] for d in filtered_w["deployments"]],
                            key="k8s_scale_dep",
                        )
                    with sc2:
                        scale_rep = st.number_input("Target Replicas", min_value=1, max_value=50, value=int(filtered_w["deployments"][0]["desired_replicas"]))
                    with sc3:
                        st.write("")
                        do_scale = st.form_submit_button("Scale Deployment", type="primary", width="stretch")
                if do_scale:
                    try:
                        dep_obj = next(d for d in filtered_w["deployments"] if d["name"] == scale_dep)
                        res = service.execute_adapter_operation(
                            session_token,
                            "kubernetes",
                            "scale_deployment",
                            environment=environment,
                            params={"namespace": dep_obj["namespace"], "name": scale_dep, "replicas": int(scale_rep)},
                        )
                        set_flash(f"Deployment '{scale_dep}' scaled to {res['data'].get('desired_replicas', scale_rep)} replica(s).")
                        st.rerun()
                    except CloudForgeError as exc:
                        render_error_banner(exc)
        else:
            render_empty_state("No Active Deployments", "Deploy the enterprise-platform Helm chart in the 'Helm Chart & Releases' tab.")

        st.markdown("#### Pod Inventory & Health Probes")
        if filtered_w["pods"]:
            st.dataframe(pd.DataFrame(filtered_w["pods"]), width="stretch", hide_index=True)
            pc1, pc2 = st.columns([2.5, 1.0])
            pod_names = [p.get("pod_name") or p.get("name") for p in filtered_w["pods"] if (p.get("pod_name") or p.get("name"))]
            with pc1:
                sel_pod = st.selectbox("Inspect Pod Logs", pod_names, key="k8s_pod_log_select")
            with pc2:
                st.write("")
                fetch_logs = st.button("Fetch Logs", key="k8s_fetch_pod_logs_btn", width="stretch")
            if fetch_logs and sel_pod:
                try:
                    pod_obj = next((p for p in filtered_w["pods"] if (p.get("pod_name") or p.get("name")) == sel_pod), {})
                    log_ns = pod_obj.get("namespace") or f"cloudforge-{environment}"
                    log_res = service.execute_adapter_operation(
                        session_token,
                        "kubernetes",
                        "pod_logs",
                        environment=environment,
                        params={"namespace": log_ns, "pod_name": sel_pod, "tail_lines": 100},
                    )
                    st.code(log_res.get("logs") or "(empty pod logs)", language="text")
                except CloudForgeError as exc:
                    render_error_banner(exc)
        else:
            render_empty_state("No Matching Pods", "No pods match the selected filter or no release is currently deployed.")

    with tab_helm:
        c_left, c_right = st.columns([1.15, 1.35], gap="medium")

        with c_left:
            st.markdown("#### Effective Helm Values (Base + Environment Merge)")
            merged = helm_vals["merged_values"]
            st.json({
                "chart": f"{helm_vals['chart_name']}:{helm_vals['chart_version']} (app {helm_vals['app_version']})",
                "replicaCount": merged.get("replicaCount"),
                "image": merged.get("image"),
                "service": merged.get("service"),
                "autoscaling": merged.get("autoscaling"),
                "vault": merged.get("vault"),
            })

            st.markdown("#### Install or Upgrade Release")
            with st.form("helm_deploy_form", border=True):
                rel_name = st.text_input("Release Name", value="cloudforge")
                rep_override = st.number_input("Replica Override", min_value=1, max_value=50, value=int(merged.get("replicaCount", 3)))
                can_deploy = ("helm:deploy" in perms) and bool(cluster.get("deployed"))
                deploy_submit = st.form_submit_button(
                    "Install / Upgrade Release",
                    type="primary",
                    disabled=not can_deploy,
                    width="stretch",
                )
            if deploy_submit:
                try:
                    res = service.deploy_helm_release(session_token, environment, rel_name, int(rep_override))
                    set_flash(f"Helm release '{res['data']['release_name']}' deployed at revision {res['data']['revision']}.")
                    st.rerun()
                except CloudForgeError as exc:
                    render_error_banner(exc)

        with c_right:
            st.markdown("#### Rendered Kubernetes Manifests")
            try:
                tpl_env = service.render_helm_manifests(session_token, environment, release_name="cloudforge")
                templates = tpl_env["data"]["templates"]
                if templates:
                    sel_tpl = st.selectbox("Select Template", list(templates.keys()), key="helm_tpl_select")
                    render_log_viewer(templates[sel_tpl], language="yaml", title=f"templates/{sel_tpl}")
                else:
                    render_empty_state("No Templates Found", "Helm chart templates directory is empty.")
            except CloudForgeError as exc:
                render_error_banner(exc)

        st.markdown("#### Release History & Rollback")
        if workloads["releases"]:
            rel_df = pd.DataFrame([
                {
                    "Release": r["release_name"],
                    "Revision": r["revision"],
                    "Prev Rev": r["previous_revision"],
                    "Status": r["status"],
                    "Deployed By": r["deployed_by"],
                    "Deployed At": r["deployed_at"],
                }
                for r in workloads["releases"]
            ])
            st.dataframe(rel_df, width="stretch", hide_index=True)

            rc1, rc2 = st.columns(2)
            with rc1:
                revs = [r["revision"] for r in workloads["releases"]]
                target_rev = st.selectbox("Target Revision for Rollback", revs, key="helm_rb_rev")
                if st.button("Rollback Release", disabled=("helm:rollback" not in perms), key="btn_helm_rb"):
                    try:
                        rb = service.rollback_helm_release(session_token, environment, "cloudforge", int(target_rev))
                        set_flash(f"Rolled back to revision {target_rev} (new revision {rb['data']['new_revision']}).")
                        st.rerun()
                    except CloudForgeError as exc:
                        render_error_banner(exc)
            with rc2:
                can_uninst = ("helm:uninstall_prod" in perms) if environment == "production" else ("helm:deploy" in perms)
                if active_rel and st.button("Uninstall Active Release", disabled=not can_uninst, key="btn_helm_uninst"):
                    def _do_uninst() -> None:
                        service.uninstall_helm_release(session_token, environment, active_rel["release_name"], active_rel["release_name"])
                        set_flash(f"Release '{active_rel['release_name']}' uninstalled.", level="warning")

                    confirm_destructive_dialog(
                        f"Uninstall Helm Release ({active_rel['release_name']})",
                        f"This removes active workload pods for '{active_rel['release_name']}' in '{environment}'.",
                        require_typed_text=active_rel["release_name"],
                        on_confirm=_do_uninst,
                    )
        else:
            render_empty_state("No Helm Releases", "Install the enterprise-platform chart to establish release revision history.")

    with tab_hpa:
        c_live, c_calc = st.columns(2, gap="medium")
        with c_live:
            st.markdown("#### Live HPA Policy")
            if active_rel:
                hpa_vals = service.get_hpa_status(session_token, environment, active_rel["release_name"])["data"]
                with st.form("hpa_policy_form", border=True):
                    min_r = st.number_input("Min Replicas", min_value=1, max_value=50, value=int(hpa_vals.get("min_replicas", 3)))
                    max_r = st.number_input("Max Replicas", min_value=1, max_value=50, value=int(hpa_vals.get("max_replicas", 15)))
                    tgt_c = st.slider("Target CPU Utilization (%)", 20, 95, int(hpa_vals.get("target_cpu_utilization_pct", 70)))
                    save_hpa = st.form_submit_button("Apply HPA Policy", type="primary", disabled=("hpa:write" not in perms), width="stretch")
                if save_hpa:
                    try:
                        service.update_hpa_policy(session_token, environment, active_rel["release_name"], int(min_r), int(max_r), int(tgt_c))
                        set_flash("HPA policy updated.")
                        st.rerun()
                    except CloudForgeError as exc:
                        render_error_banner(exc)
            else:
                render_empty_state("No Active Release HPA", "Deploy a Helm release to configure live HPA bounds.")

        with c_calc:
            st.markdown("#### HPA What-If Scaling Calculator (HYPOTHETICAL_ESTIMATE)")
            st.latex(r"\text{DesiredReplicas} = \left\lceil \text{CurrentReplicas} \times \frac{\text{CurrentCPU}}{\text{TargetCPU}} \right\rceil")
            c_rep = st.number_input("Current Replicas", min_value=1, max_value=30, value=3, key="hpa_sim_rep")
            c_cpu = st.slider("Simulated CPU Utilization (%)", 10.0, 100.0, 85.0, 5.0, key="hpa_sim_cpu")
            t_cpu = st.slider("Target CPU Threshold (%)", 20.0, 95.0, 70.0, 5.0, key="hpa_sim_tgt")
            try:
                sim_env = service.simulate_hpa_scaling(session_token, environment, int(c_rep), float(c_cpu), float(t_cpu))
                sim = sim_env["data"]
                render_provenance_bar(sim_env, extra_note=f"Chart Bounds: [{sim['min_replicas']}, {sim['max_replicas']}]")
                render_kpi_row([
                    {"label": "Metric Ratio", "value": str(sim["calculated_ratio"]), "subtext": "Current / Target"},
                    {"label": "Desired Replicas", "value": str(sim["desired_replicas"]), "subtext": sim["scale_action"], "provenance": sim_env["provenance"]},
                ])
            except CloudForgeError as exc:
                render_error_banner(exc)

    with tab_nodes:
        st.markdown("#### Worker Node Capacity & Status")
        nodes = workloads["nodes"]
        if nodes:
            st.dataframe(pd.DataFrame(nodes), width="stretch", hide_index=True)

            nc1, nc2 = st.columns(2, gap="medium")
            with nc1:
                st.markdown("#### Node Memory Pressure Evaluation")
                with st.form("node_pressure_form", border=True):
                    n_sel = st.selectbox("Target Node", [n["node"] for n in nodes], key="np_node")
                    m_pct = st.slider("Memory Utilization (%)", 40.0, 99.0, 94.0, 1.0, key="np_mem")
                    dry_run = st.checkbox("Dry-Run Only (No Cluster State Mutation)", value=True)
                    eval_sub = st.form_submit_button("Evaluate Pressure Policy", type="primary", width="stretch")
                if eval_sub:
                    try:
                        ev_env = service.evaluate_node_pressure(session_token, environment, n_sel, float(m_pct), dry_run=dry_run)
                        ev = ev_env["data"]
                        if ev["eviction_triggered"]:
                            st.warning(f"Condition: {ev['condition']} ({ev['memory_usage_pct']}%) · {ev_env['provenance']}")
                            st.dataframe(pd.DataFrame(ev["evicted_pods"]), width="stretch", hide_index=True)
                        else:
                            st.success(f"Node {n_sel} operating normally ({m_pct}%). Schedulable: True.")
                    except CloudForgeError as exc:
                        render_error_banner(exc)

            with nc2:
                st.markdown("#### Node Scheduling & PDB-Aware Drain")
                m_node = st.selectbox("Select Node for Maintenance", [n["node"] for n in nodes], key="drain_node")
                b1, b2, b3 = st.columns(3)
                with b1:
                    if st.button("Cordon", disabled=("node:drain" not in perms), width="stretch", key="btn_cordon"):
                        try:
                            service.manage_node_scheduling(session_token, environment, m_node, "cordon", confirm=True)
                            set_flash(f"Node '{m_node}' cordoned.")
                            st.rerun()
                        except CloudForgeError as exc:
                            render_error_banner(exc)
                with b2:
                    if st.button("Uncordon", disabled=("node:drain" not in perms), width="stretch", key="btn_uncordon"):
                        try:
                            service.manage_node_scheduling(session_token, environment, m_node, "uncordon", confirm=True)
                            set_flash(f"Node '{m_node}' uncordoned.")
                            st.rerun()
                        except CloudForgeError as exc:
                            render_error_banner(exc)
                with b3:
                    if st.button("Drain Node", disabled=("node:drain" not in perms), width="stretch", key="btn_drain"):
                        def _do_drain() -> None:
                            res = service.manage_node_scheduling(session_token, environment, m_node, "drain", confirm=True)
                            set_flash(f"Drained node '{m_node}'; migrated {res['data']['migrated_pods_count']} pod(s).", level="warning")

                        confirm_destructive_dialog(
                            f"Drain Worker Node ({m_node})",
                            "This cordons the node and evicts workload pods using PodDisruptionBudget checks.",
                            require_typed_text=None,
                            on_confirm=_do_drain,
                        )
        else:
            render_empty_state("No Worker Nodes", "Deploy Terraform infrastructure first to register worker nodes.")

    with tab_events:
        st.markdown("#### Cluster & Workload Activity Events")
        ev_list = events_env["data"]["events"]
        if ev_list:
            st.dataframe(pd.DataFrame(ev_list), width="stretch", hide_index=True)
        else:
            render_empty_state("No Cluster Events", "Helm deployments, HPA updates, and node operations will appear here.")
