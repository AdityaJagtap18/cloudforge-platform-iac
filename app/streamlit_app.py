"""
CloudForge-IaC — Enterprise Cloud Infrastructure & Operations Control Plane.
Main Streamlit application shell coordinating server-verified auth/RBAC,
shared design system, left-hand navigation, and all 20 functional domains.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pandas as pd
import streamlit as st

from app.components.dashboard_overview import render_dashboard_page
from app.components.k8s_workload_viewer import render_k8s_workload_viewer
from app.components.monitoring_telemetry import render_monitoring_telemetry
from app.components.operations_pages import (
    render_audit_logs_page,
    render_benchmarks_page,
    render_jobs_history_page,
    render_settings_page,
)
from app.components.system_topology_view import (
    render_chaos_engineering_page,
    render_system_design_page,
)
from app.components.terraform_dashboard import render_terraform_dashboard
from app.components.vault_secret_manager import render_vault_secret_manager
from app.ui.components import (
    render_error_banner,
    render_flash_message,
    render_top_bar,
)
from app.ui.theme import inject_theme_css
from src.services.persistence import LOCAL_DEV_SEED_USERS
from src.services.platform_service import CloudForgePlatformService
from src.utils.config import ConfigService
from src.utils.errors import AuthenticationError, CloudForgeError


NAV_SECTIONS = [
    ("Overview", [
        ("Dashboard", ":material/dashboard:"),
    ]),
    ("Infrastructure & Runtime", [
        ("Terraform IaC", ":material/deployed_code:"),
        ("Kubernetes & Helm", ":material/hub:"),
        ("System Design", ":material/account_tree:"),
    ]),
    ("Security & Observability", [
        ("Vault & Secrets", ":material/key:"),
        ("Observability", ":material/monitoring:"),
        ("Chaos Engineering", ":material/bolt:"),
    ]),
    ("Operations & Governance", [
        ("Benchmarks", ":material/speed:"),
        ("Audit Logs", ":material/receipt_long:"),
        ("Jobs & Execution History", ":material/work_history:"),
        ("Settings", ":material/settings:"),
    ]),
]

PAGE_TO_SECTION = {
    page: sec
    for sec, items in NAV_SECTIONS
    for page, _ in items
}


@st.cache_resource
def get_platform_service(db_path: str = "", data_dir: str = "", env_name: str = "local") -> CloudForgePlatformService:
    """Return stateless shared CloudForgePlatformService singleton backed by SQLite WAL."""
    return CloudForgePlatformService(
        environment=env_name,
        db_path=db_path or None,
        data_dir=data_dir or None,
    )


def _render_login_view(service: CloudForgePlatformService) -> None:
    _, mid, _ = st.columns([1.2, 1.4, 1.2])
    with mid:
        st.markdown(
            '<div class="cf-surface" style="margin-top: 2rem; padding: 22px 24px;">'
            '<div class="cf-brand" style="border-bottom: none; margin-bottom: 4px;">'
            '<div class="cf-brand-mark">CF</div>'
            '<div><div class="cf-brand-title" style="font-size: 1.1rem;">CloudForge-IaC</div>'
            '<div class="cf-brand-sub">Enterprise Infrastructure &amp; Operations Control Plane</div></div>'
            '</div>'
            '<p style="font-size: 0.84rem; color: #475569; margin-bottom: 4px;">'
            'Sign in with your operator credentials. Permissions and dashboard access are enforced server-side.'
            '</p></div>',
            unsafe_allow_html=True,
        )

        with st.form("login_form", border=True):
            username = st.text_input("Username", placeholder="e.g. admin")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submit = st.form_submit_button("Sign In", type="primary", width="stretch")

        if submit:
            try:
                res = service.auth.login(username=username, password=password)
                st.session_state["session_token"] = res["session_token"]
                st.session_state["nav_page"] = "Dashboard"
                st.rerun()
            except CloudForgeError as exc:
                render_error_banner(exc)

        if service.environment == "local":
            with st.expander("Local Development Accounts (ENVIRONMENT=local)"):
                df_creds = pd.DataFrame([
                    {"Username": u, "Role": r, "Password": p}
                    for u, _, p, r in LOCAL_DEV_SEED_USERS
                ])
                st.dataframe(df_creds, width="stretch", hide_index=True)


def main() -> None:
    st.set_page_config(
        page_title="CloudForge-IaC | Enterprise Platform Control Plane",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_theme_css()

    runtime_cfg = ConfigService().load_settings()
    service = get_platform_service(
        db_path=runtime_cfg.db_path or "",
        data_dir=runtime_cfg.data_dir or "",
        env_name=runtime_cfg.environment,
    )

    session_token = st.session_state.get("session_token")
    if not session_token:
        _render_login_view(service)
        return

    try:
        actor = service.auth.resolve_actor(session_token)
        views = service.auth.get_allowed_views(session_token)
    except AuthenticationError as exc:
        st.session_state.pop("session_token", None)
        st.warning(exc.user_message)
        _render_login_view(service)
        return

    allowed_tabs = set(views["allowed_tabs"])
    current_page = st.session_state.get("nav_page", "Dashboard")
    if current_page not in allowed_tabs:
        current_page = "Dashboard"
        st.session_state["nav_page"] = current_page

    # Auto-clear ephemeral Vault password when navigating off Vault & Secrets
    if current_page != "Vault & Secrets":
        st.session_state.pop("ephemeral_issued_cred", None)
        st.session_state.pop("ephemeral_issued_prov", None)

    # Sidebar Shell
    with st.sidebar:
        st.markdown(
            '<div class="cf-brand">'
            '<div class="cf-brand-mark">CF</div>'
            '<div><div class="cf-brand-title">CloudForge-IaC</div>'
            '<div class="cf-brand-sub">Platform Control Plane</div></div>'
            '</div>',
            unsafe_allow_html=True,
        )

        selected_env = st.selectbox(
            "Target Environment",
            ["local", "staging", "production"],
            index=["local", "staging", "production"].index(st.session_state.get("selected_env", "local")),
            key="sidebar_env_sel",
        )
        st.session_state["selected_env"] = selected_env

        for section_title, items in NAV_SECTIONS:
            visible_items = [(label, icon) for label, icon in items if label in allowed_tabs]
            if not visible_items:
                continue
            st.markdown(f'<div class="cf-nav-section">{section_title}</div>', unsafe_allow_html=True)
            for label, icon in visible_items:
                is_active = label == current_page
                if st.button(
                    label,
                    icon=icon,
                    type="primary" if is_active else "secondary",
                    width="stretch",
                    key=f"nav_btn_{label}",
                ):
                    st.session_state["nav_page"] = label
                    st.rerun()

        st.markdown(
            f'<div class="cf-user-card">'
            f'<div class="cf-user-name">{actor.username}</div>'
            f'<div class="cf-user-role">{actor.role_name}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )
        if st.button("Sign Out", icon=":material/logout:", width="stretch", key="btn_sign_out"):
            service.auth.logout(session_token)
            for k in list(st.session_state.keys()):
                st.session_state.pop(k, None)
            st.rerun()

    # Top Header Bar with live connectivity & alert indicators
    try:
        ov_summary = service.get_dashboard_overview(session_token, selected_env)["data"]
        firing_alerts = ov_summary["firing_alerts_count"]
        live_conn = ov_summary["live_connected_count"]
        total_adapters = ov_summary["total_adapters"]
    except CloudForgeError:
        firing_alerts, live_conn, total_adapters = 0, 0, 6

    render_top_bar(
        section=PAGE_TO_SECTION.get(current_page, "Platform"),
        page_title=current_page,
        environment=selected_env,
        username=actor.username,
        role_name=actor.role_name,
        firing_alerts_count=firing_alerts,
        live_connected_count=live_conn,
        total_adapters=total_adapters,
    )
    render_flash_message()

    # Route to selected functional domain page
    if current_page == "Dashboard":
        render_dashboard_page(service, session_token, selected_env, actor.permissions)
    elif current_page == "Terraform IaC":
        render_terraform_dashboard(service, session_token, selected_env, actor.permissions)
    elif current_page == "Kubernetes & Helm":
        render_k8s_workload_viewer(service, session_token, selected_env, actor.permissions)
    elif current_page == "Vault & Secrets":
        render_vault_secret_manager(service, session_token, selected_env, actor.permissions, actor.role_name)
    elif current_page == "Observability":
        render_monitoring_telemetry(service, session_token, selected_env, actor.permissions)
    elif current_page == "System Design":
        render_system_design_page(service, session_token, selected_env)
    elif current_page == "Chaos Engineering":
        render_chaos_engineering_page(service, session_token, selected_env, actor.permissions)
    elif current_page == "Benchmarks":
        render_benchmarks_page(service, session_token, selected_env, actor.permissions)
    elif current_page == "Audit Logs":
        render_audit_logs_page(service, session_token)
    elif current_page == "Jobs & Execution History":
        render_jobs_history_page(service, session_token, selected_env)
    elif current_page == "Settings":
        render_settings_page(service, session_token, actor.permissions)


if __name__ == "__main__":
    main()
