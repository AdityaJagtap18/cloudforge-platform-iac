"""
PRJ-08: CloudForge-IaC - Kubernetes Workloads & Helm Viewer Component
Displays Helm chart configuration, rendered manifests, HPA autoscaling calculations,
and node pressure simulation.
"""

import streamlit as st
import pandas as pd
from src.core.k8s_helm_manager import KubernetesHelmManager


def render_k8s_workload_viewer(k8s_manager: KubernetesHelmManager):
    st.subheader("☸️ Kubernetes & Helm Workload Management")
    st.markdown(
        "Manages cloud-native microservices with production Helm charts, "
        "Horizontal Pod Autoscalers (HPA), and node resource pressure evictions."
    )

    tab1, tab2, tab3 = st.tabs(["Helm Chart & Templates", "HPA Autoscaling Engine", "Node Pressure & Eviction"])

    with tab1:
        st.markdown("#### Rendered Helm Release Summary")
        env = st.radio("Helm Values Profile", ["local", "production"], horizontal=True)
        summary = k8s_manager.render_manifest_summary(environment=env)

        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("Chart", summary["chart_name"])
        with col2:
            st.metric("Base Replicas", summary["replica_count"])
        with col3:
            st.metric("HPA Enabled", "true" if summary["hpa_enabled"] else "false")
        with col4:
            st.metric("Vault Injector", "active" if summary["vault_injection_enabled"] else "disabled")

        st.markdown("##### Rendered Kubernetes Template Manifests")
        st.write(summary["rendered_templates"])

    with tab2:
        st.markdown("#### Horizontal Pod Autoscaling (HPA) Formula")
        st.latex(
            r"\text{DesiredReplicas} = \left\lceil \text{CurrentReplicas} \times "
            r"\frac{\text{CurrentMetricValue}}{\text{TargetMetricValue}} \right\rceil"
        )

        c1, c2, c3 = st.columns(3)
        with c1:
            curr_rep = st.number_input("Current Replicas", min_value=1, max_value=30, value=3)
        with c2:
            curr_cpu = st.slider("Current CPU Utilization (%)", min_value=10.0, max_value=100.0, value=85.0, step=5.0)
        with c3:
            target_cpu = st.slider("Target CPU Utilization (%)", min_value=40.0, max_value=90.0, value=70.0, step=5.0)

        hpa_res = k8s_manager.compute_hpa_scaling(
            current_replicas=curr_rep,
            current_cpu_utilization=curr_cpu,
            target_cpu_utilization=target_cpu,
            min_replicas=3,
            max_replicas=20
        )

        mc1, mc2, mc3 = st.columns(3)
        with mc1:
            st.metric("Target Metric Ratio", hpa_res["calculated_ratio"])
        with mc2:
            st.metric("Calculated Desired Replicas", hpa_res["desired_replicas"])
        with mc3:
            st.metric("Action", hpa_res["scale_action"])

    with tab3:
        st.markdown("#### Node Memory Pressure & Eviction Simulation")
        st.markdown("Simulate high memory load on a cluster node to verify Kubelet pod eviction onto surviving nodes.")

        node_select = st.selectbox("Select Node", ["worker-node-01", "worker-node-02", "worker-node-03"], index=1)
        mem_pressure = st.slider("Node Memory Utilization (%)", min_value=40.0, max_value=99.0, value=94.0, step=1.0)

        if st.button("🧪 Trigger Node Pressure Evaluation", key="btn_eval_node"):
            evict_res = k8s_manager.simulate_node_pressure_and_eviction(node_name=node_select, memory_usage_pct=mem_pressure)
            if evict_res["eviction_triggered"]:
                st.error(f"🚨 Condition: {evict_res['condition']} (Memory: {evict_res['memory_usage_pct']}%)")
                st.warning(evict_res["remediation"])
                st.write(f"**Evicted Pods ({evict_res['evicted_pods_count']}):**")
                st.dataframe(pd.DataFrame(evict_res["evicted_pods"]), use_container_width=True)
            else:
                st.success(f"✅ Node {node_select} operating normally ({mem_pressure}% used). Schedulable: True.")
