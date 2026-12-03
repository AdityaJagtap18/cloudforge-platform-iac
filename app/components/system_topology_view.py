"""Redesigned System Design Topology and Chaos Engineering Pages for CloudForge-IaC."""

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


def render_system_design_page(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
) -> None:
    render_page_header(
        "System Design & Multi-AZ Topology",
        "Inspect multi-tier high-availability architecture, availability zone distribution, zero-trust security boundaries, and live tier health.",
    )

    try:
        topo_env = service.get_topology_health(session_token, environment)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    topo = topo_env["data"]
    spec = topo["spec"]
    tiers_health = topo["tiers_health"]

    render_provenance_bar(topo_env, extra_note=f"Region: {spec['region']} · Zones: {', '.join(spec['availability_zones'])}")

    render_kpi_row([
        {"label": "Target Region", "value": spec["region"], "subtext": f"{len(spec['availability_zones'])} Availability Zones"},
        {"label": "Control Plane", "value": tiers_health["control_plane"], "subtext": "Kubernetes EKS / Kind", "provenance": topo_env["provenance"]},
        {"label": "Secrets Engine", "value": tiers_health["secrets_engine"], "subtext": "HashiCorp Vault HA"},
        {"label": "Observability Tier", "value": tiers_health["observability_tier"], "subtext": "Prometheus & Grafana"},
        {"label": "Database Tier", "value": tiers_health["database_tier"], "subtext": "Synchronous Replication (RPO=0)"},
    ])

    st.markdown("#### Architecture Tier Matrix & Live Health")
    tiers = []
    for tier_key, info in spec["architecture_tiers"].items():
        tiers.append({
            "Tier": tier_key.replace("_", " ").title(),
            "Component": info["component"],
            "Resilience Design": info.get("distribution") or info.get("redundancy") or info.get("nodes") or info.get("replication") or info.get("storage"),
            "Target SLA": info.get("sla") or info.get("failover_sla") or f"RTO {info.get('rto_seconds', 0)}s / RPO {info.get('rpo_seconds', 0)}s" if "rpo_seconds" in info else info.get("scrape_cadence", "-"),
            "Live Status": tiers_health.get(tier_key, "UNKNOWN"),
        })
    st.dataframe(pd.DataFrame(tiers), width="stretch", hide_index=True)

    st.markdown("#### Zero-Trust Security Boundaries")
    sec_rows = [{"Control": b, "Scope": "Platform-Wide"} for b in spec["security_boundaries"]]
    st.dataframe(pd.DataFrame(sec_rows), width="stretch", hide_index=True)


def render_chaos_engineering_page(
    service: CloudForgePlatformService,
    session_token: str,
    environment: str,
    perms: frozenset,
) -> None:
    render_page_header(
        "Chaos Engineering & Disaster Recovery",
        "Execute allowlist-validated fault injection experiments, measure Recovery Time Objectives (RTO), and verify durable delta cleanup.",
    )

    try:
        hist_env = service.list_chaos_experiments(session_token)
    except CloudForgeError as exc:
        render_error_banner(exc)
        return

    exps = hist_env["data"]["experiments"]
    render_provenance_bar(hist_env, extra_note="Allowlisted Environments: local, staging (production blocked)")

    if exps:
        latest = exps[0]
        render_kpi_row([
            {"label": "Total Experiments", "value": str(len(exps)), "subtext": "Persisted runs"},
            {"label": "Latest Scenario", "value": latest["scenario_type"], "subtext": f"Env: {latest['environment']}"},
            {"label": "Measured RTO", "value": f"{latest['measured_rto_seconds']}s", "subtext": "Target: < 30.0s", "provenance": latest["provenance"]},
            {"label": "Cleanup Verified", "value": "YES" if latest["cleanup_verified"] else "NO", "subtext": f"Outcome: {latest['status']}"},
        ])

    c_cfg, c_hist = st.columns([1.0, 1.5], gap="medium")

    with c_cfg:
        st.markdown("#### Experiment Configuration")
        if environment == "production":
            st.error("Chaos experiments are blocked in 'production' by environment allowlist policy.")
        scenario = st.selectbox(
            "Fault Injection Scenario",
            [
                ("Availability Zone Outage (AZ-C isolation)", "az_outage"),
                ("HashiCorp Vault Active Leader Crash (SIGKILL)", "vault_leader_crash"),
                ("Worker Node OOM Exhaustion (98% memory spike)", "node_oom_kill"),
            ],
            format_func=lambda x: x[0],
            key="chaos_scenario_sel",
        )
        can_chaos = ("chaos:execute" in perms) and (environment != "production")
        if st.button(
            "Configure & Execute Chaos Test",
            type="primary",
            icon=":material/bolt:",
            disabled=not can_chaos,
            width="stretch",
            key="btn_chaos_open_dlg",
        ):
            def _do_chaos() -> None:
                res = service.run_chaos_experiment(session_token, environment=environment, scenario_type=scenario[1], confirm=True)
                d = res["data"]
                lvl = "success" if d["status"] == "SLA_MET" else "error"
                set_flash(
                    f"Chaos '{d['scenario_type']}' finished: {d['status']} (RTO {d['measured_rto_seconds']}s, RPO {d['rpo_records_lost']}, {res['provenance']}).",
                    level=lvl,
                )

            confirm_destructive_dialog(
                f"Execute Chaos Experiment ({scenario[1]})",
                f"Injects fault into '{environment}'. Pre-experiment state snapshot and delta-only cleanup will run automatically.",
                require_typed_text=None,
                on_confirm=_do_chaos,
            )

    with c_hist:
        st.markdown("#### Experiment Execution History")
        if exps:
            df = pd.DataFrame([
                {
                    "Executed At": e["executed_at"],
                    "Env": e["environment"],
                    "Scenario": e["scenario_type"],
                    "RTO (s)": e["measured_rto_seconds"],
                    "RPO": e["rpo_records_lost"],
                    "Status": e["status"],
                    "Cleanup": "Verified" if e["cleanup_verified"] else "Pending",
                    "Provenance": e["provenance"],
                    "Actor": e.get("actor") or "-",
                }
                for e in exps
            ])
            st.dataframe(df, width="stretch", hide_index=True)
        else:
            render_empty_state("No Chaos Experiments", "Deploy infrastructure in 'local' or 'staging' and run an experiment to record RTO/RPO evidence.")
