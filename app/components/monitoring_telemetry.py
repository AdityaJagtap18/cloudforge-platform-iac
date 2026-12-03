"""Redesigned Observability, Alerts & Grafana Panels Workspace for CloudForge-IaC."""

import altair as alt
import pandas as pd
import streamlit as st

from app.ui.components import (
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


def _line_chart(df: pd.DataFrame, x_col: str, y_col: str, title: str, color: str = "#1D4ED8"):
    chart = (
        alt.Chart(df)
        .mark_line(point=True, strokeWidth=2, color=color)
        .encode(
            x=alt.X(x_col, title=None, axis=alt.Axis(labels=False, ticks=False)),
            y=alt.Y(y_col, title=None),
            tooltip=[x_col, y_col],
        )
        .properties(title=title, height=210)
        .configure_view(stroke="#E2E8F0")
        .configure_title(fontSize=13, anchor="start", color="#0F172A")
        .configure_axis(gridColor="#F1F5F9", labelColor="#64748B")
    )
    st.altair_chart(chart, width="stretch")


def render_monitoring_telemetry(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
    perms: frozenset,
) -> None:
    render_page_header(
        "Observability & Alerting",
        "Monitor cluster utilization, reproduce Grafana platform overview panels, manage alert acknowledgements and silences, and inspect Prometheus exposition output.",
    )

    try:
        snap_env = service.get_telemetry_snapshot(session_token, environment)
        alerts_env = service.sync_alerts(session_token, environment)
        graf_env = service.get_grafana_panel_data(session_token, environment)
        expo_env = service.get_prometheus_exposition(session_token, environment)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    snap = snap_env["data"]
    alerts_data = alerts_env["data"]
    graf_data = graf_env["data"]
    expo_data = expo_env["data"]

    render_provenance_bar(snap_env, extra_note=f"Environment: {environment}")

    p99_ms = int(snap["workload_metrics"]["http_request_duration_seconds_p99"] * 1000)
    firing_cnt = sum(1 for a in alerts_data["alerts"] if a["source_state"] == "FIRING")
    render_kpi_row([
        {"label": "HTTP Requests (5m)", "value": f"{snap['workload_metrics']['http_requests_total']:,}", "subtext": "http_requests_total", "provenance": snap_env["provenance"]},
        {"label": "p99 HTTP Latency", "value": f"{p99_ms} ms", "subtext": "Threshold: <= 450 ms", "provenance": snap_env["provenance"]},
        {"label": "Active Vault Leases", "value": str(snap["vault_metrics"]["vault_secret_lease_count"]), "subtext": f"Min TTL: {snap['vault_metrics']['vault_active_lease_min_ttl_seconds']}s"},
        {"label": "Firing Alerts", "value": str(firing_cnt), "subtext": f"Total tracked: {len(alerts_data['alerts'])}"},
    ])

    tab_graf, tab_alerts, tab_nodes, tab_expo = st.tabs([
        "Grafana Overview Panels",
        "Alerts & Acknowledgements",
        "Node Telemetry",
        "Prometheus Exposition & Targets",
    ])

    with tab_graf:
        st.markdown(f"#### {graf_data['dashboard_title']}")
        samples = graf_data["samples"]
        if samples:
            df_s = pd.DataFrame(samples)
            c1, c2 = st.columns(2, gap="medium")
            with c1:
                _line_chart(df_s, "timestamp", "cluster_cpu_pct", "Panel 1: Platform Cluster CPU Utilization (%)", "#1D4ED8")
                _line_chart(df_s, "timestamp", "active_vault_leases", "Panel 3: HashiCorp Vault Active Secret Leases", "#047857")
            with c2:
                _line_chart(df_s, "timestamp", "available_replicas", "Panel 2: Active Microservice Replicas (HPA)", "#0369A1")
                _line_chart(df_s, "timestamp", "node_memory_pct", "Panel 4: Peak Node Memory Utilization (%)", "#B45309")
            _line_chart(df_s, "timestamp", "p99_latency_ms", "Panel 5: p99 HTTP Request Latency (ms)", "#475569")
        else:
            render_empty_state("No Metric Samples", "Refresh telemetry to collect time-series samples.")

    with tab_alerts:
        st.markdown("#### Authoritative Alert State (Separated Source vs. Operator Ack & Silence)")
        st.caption("Source state (`FIRING` / `RESOLVED`) reflects Prometheus or rule evaluation. Operators can acknowledge or silence firing alerts without falsifying source state.")
        if alerts_data["alerts"]:
            df_al = pd.DataFrame([
                {
                    "ID": a["id"],
                    "Alert": a["alert_name"],
                    "Severity": a["severity"],
                    "Value": a["current_value"],
                    "Threshold": a["threshold"],
                    "Source State": a["source_state"],
                    "Ack State": a["ack_state"],
                    "Ack By": a.get("ack_by_username") or "-",
                    "Silence State": a["silence_state"],
                    "Fired At": a["fired_at"],
                }
                for a in alerts_data["alerts"]
            ])
            st.dataframe(df_al, width="stretch", hide_index=True)

            firing_list = [a for a in alerts_data["alerts"] if a["source_state"] == "FIRING"]
            if firing_list and "alerts:ack_silence" in perms:
                st.markdown("#### Operator Acknowledgement & Silence")
                with st.form("alert_ack_form", border=True):
                    sel_al = st.selectbox("Select Firing Alert", [a["id"] for a in firing_list], format_func=lambda x: next(a["alert_name"] for a in firing_list if a["id"] == x))
                    ack_note = st.text_input("Operator Note", value="Investigating threshold breach")
                    c_a1, c_a2 = st.columns(2)
                    with c_a1:
                        do_ack = st.form_submit_button("Acknowledge Alert", type="primary", width="stretch")
                    with c_a2:
                        do_sil = st.form_submit_button("Silence (30m)", width="stretch")
                if do_ack or do_sil:
                    try:
                        act = "acknowledge" if do_ack else "silence"
                        service.acknowledge_or_silence_alert(session_token, sel_al, act, ack_note=ack_note, silence_minutes=30)
                        set_flash(f"Alert {act}d (source_state remains authoritative).")
                        st.rerun()
                    except CloudForgeError as exc:
                        render_error_banner(exc)
        else:
            st.success("All monitored metrics are within thresholds. Zero alerts firing.")

        st.markdown("#### Alertmanager Silences & Notification Receivers")
        try:
            sil_env = service.list_alertmanager_silences(session_token)
            silences = sil_env.get("data", {}).get("silences", [])
            active_silences = [s for s in silences if s.get("state") in {"active", "pending", None} or s.get("id")]
            if active_silences:
                st.dataframe(pd.DataFrame(active_silences), width="stretch", hide_index=True)
                if "alerts:ack_silence" in perms:
                    sc1, sc2 = st.columns([2.2, 1.0])
                    with sc1:
                        del_sid = st.selectbox(
                            "Select Silence to Expire",
                            [s["id"] for s in active_silences if s.get("id")],
                            key="am_expire_sid",
                        )
                    with sc2:
                        st.write("")
                        if st.button("Expire Silence", key="am_expire_btn", width="stretch"):
                            service.delete_alertmanager_silence(session_token, del_sid)
                            set_flash(f"Silence '{del_sid}' expired.")
                            st.rerun()
            else:
                st.info("No active Alertmanager silences.")
            rec_env = service.execute_adapter_operation(session_token, "alertmanager", "list_receivers")
            receivers = rec_env.get("data", {}).get("receivers", [])
            if receivers:
                st.caption("Configured Alertmanager receivers: " + ", ".join(str(r.get("name", r)) for r in receivers))
        except CloudForgeError as exc:
            render_error_banner(exc)

        st.markdown("---")
        st.markdown("#### Isolated What-If Alert Simulator (HYPOTHETICAL_ESTIMATE)")
        st.caption("Purely hypothetical threshold evaluation. Does not write to the operational alerts table.")
        wc1, wc2, wc3 = st.columns(3)
        with wc1:
            t_p99 = st.slider("What-If p99 Latency (s)", 0.05, 0.90, 0.32, 0.05)
        with wc2:
            t_mem = st.slider("What-If Node Memory (%)", 40.0, 98.0, 75.0, 2.0)
        with wc3:
            t_ttl = st.slider("What-If Min Vault TTL (s)", 10, 300, 180, 10)
        sim_env = service.simulate_alert_thresholds(session_token, float(t_p99), float(t_mem), int(t_ttl))
        sim_al = sim_env["data"]["simulated_alerts"]
        if sim_al:
            st.warning(f"Hypothetical simulation triggered {len(sim_al)} alert(s) (non-persisted):")
            st.dataframe(pd.DataFrame(sim_al), width="stretch", hide_index=True)
        else:
            st.info("Hypothetical thresholds remain within normal bounds (0 simulated alerts).")

    with tab_nodes:
        st.markdown("#### Worker Node Telemetry")
        st.dataframe(pd.DataFrame(snap["node_metrics"]), width="stretch", hide_index=True)

    with tab_expo:
        oc1, oc2 = st.columns(2, gap="medium")
        with oc1:
            st.markdown("#### Grafana Health Check")
            try:
                gh = service.check_grafana_health(session_token)["data"]
                if gh["healthy"]:
                    st.success(f"Grafana online: {gh['detail']}")
                else:
                    st.info(f"Grafana unavailable locally: {gh['detail']}")
            except CloudForgeError as exc:
                render_error_banner(exc)
        with oc2:
            st.markdown("#### Prometheus `/metrics` HTTP Exporter")
            try:
                exp_st = service.get_metrics_exporter_status(session_token)
                if exp_st["running"]:
                    st.success(f"Listening on {exp_st['endpoint']}")
                    if "system:maintain" in perms and st.button("Stop Metrics Exporter", key="btn_stop_exp"):
                        service.stop_metrics_exporter(session_token)
                        set_flash("Prometheus metrics exporter stopped.")
                        st.rerun()
                else:
                    st.info(f"Exporter stopped (configured: http://{exp_st['host']}:{exp_st['port']}/metrics)")
                    if "system:maintain" in perms and st.button("Start Metrics Exporter", type="primary", key="btn_start_exp"):
                        p_bound = service.start_metrics_exporter(session_token)
                        set_flash(f"Prometheus metrics exporter listening on port {p_bound}.")
                        st.rerun()
            except CloudForgeError as exc:
                render_error_banner(exc)

        st.markdown("#### Canonical Alerting Rules (`alert_rules.yml` & Helm)")
        try:
            rules_rows = service.get_alert_rules(session_token)["data"]["rules"]
            if rules_rows:
                st.dataframe(pd.DataFrame(rules_rows), width="stretch", hide_index=True)
        except CloudForgeError as exc:
            render_error_banner(exc)

        st.markdown("#### Ad-Hoc PromQL Query (Prometheus Adapter)")
        with st.form("promql_query_form", border=True):
            promql_in = st.text_input("PromQL Expression", value="vault_secret_lease_count")
            run_q = st.form_submit_button("Run PromQL Query")
        if run_q:
            try:
                q_res = service.query_prometheus_promql(session_token, promql_in)
                st.caption(f"Execution: `{q_res['execution_mode']}` · Provenance: `{q_res['provenance']}`")
                st.json(q_res["data"])
            except CloudForgeError as exc:
                render_error_banner(exc)

        st.markdown("#### Configured Scrape Targets")
        if expo_data["targets"]:
            st.dataframe(pd.DataFrame(expo_data["targets"]), width="stretch", hide_index=True)
        st.markdown("#### Prometheus Exposition Output (`/metrics`)")
        render_log_viewer(expo_data["exposition_text"], language="text")
