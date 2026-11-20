"""
PRJ-08: CloudForge-IaC - Prometheus & Grafana Observability Component
Visualizes cluster telemetry, PromQL alerts, and Prometheus exposition formats.
"""

import streamlit as st
import pandas as pd
from src.core.metrics_collector import PrometheusMetricsCollector


def render_monitoring_telemetry(collector: PrometheusMetricsCollector):
    st.subheader("📊 Observability: Prometheus & Grafana Monitoring")
    st.markdown(
        "Monitors infrastructure resource utilization, microservice latency distributions, "
        "and evaluates PromQL alerting rules."
    )

    snap = collector.generate_current_metrics()

    # Top KPI cards
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("HTTP Requests (5m)", f"{snap['workload_metrics']['http_requests_total']:,}")
    with col2:
        st.metric("p99 Latency", f"{int(snap['workload_metrics']['http_request_duration_seconds_p99'] * 1000)} ms")
    with col3:
        st.metric("Vault Leases", snap["vault_metrics"]["vault_secret_lease_count"])
    with col4:
        st.metric("Vault HA Mode", snap["vault_metrics"]["vault_ha_mode"].upper())

    tab1, tab2, tab3 = st.tabs(["Node Telemetry", "PromQL Alert Rules", "Prometheus Exposition Plaintext"])

    with tab1:
        st.markdown("#### Worker Node Status & Resource Utilization")
        df_nodes = pd.DataFrame(snap["node_metrics"])
        st.dataframe(df_nodes, use_container_width=True)

    with tab2:
        st.markdown("#### PromQL Active Alert Rule Evaluation")
        st.markdown("Simulate telemetry conditions to trigger or resolve Prometheus alerts.")

        c1, c2, c3 = st.columns(3)
        with c1:
            test_p99 = st.slider("Test p99 Latency (s)", 0.05, 0.80, 0.32, 0.05)
        with c2:
            test_mem = st.slider("Test Node Memory (%)", 50.0, 98.0, 75.0, 2.0)
        with c3:
            test_ttl = st.slider("Test Min Vault Lease TTL (s)", 10, 300, 180, 10)

        alerts = collector.evaluate_alert_rules(
            p99_latency_seconds=test_p99,
            node_memory_pct=test_mem,
            min_vault_ttl_seconds=test_ttl
        )

        if alerts:
            st.error(f"🚨 {len(alerts)} Active Alert(s) Triggered!")
            st.dataframe(pd.DataFrame(alerts), use_container_width=True)
        else:
            st.success("✅ All metrics within normal operating thresholds. Zero alerts firing.")

    with tab3:
        st.markdown("#### Raw Prometheus Scrape Payload (`/metrics`)")
        expo_text = collector.format_prometheus_exposition()
        st.code(expo_text, language="text")
