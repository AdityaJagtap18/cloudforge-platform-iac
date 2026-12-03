"""Centralized design tokens and light enterprise CSS for CloudForge-IaC."""

import streamlit as st

TOKENS = {
    "bg_canvas": "#F8FAFC",
    "bg_surface": "#FFFFFF",
    "bg_subtle": "#F1F5F9",
    "border": "#E2E8F0",
    "border_strong": "#CBD5E1",
    "text_primary": "#0F172A",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
    "accent": "#1D4ED8",
    "accent_soft": "#EFF6FF",
    "success": "#047857",
    "success_bg": "#ECFDF5",
    "success_border": "#A7F3D0",
    "warning": "#B45309",
    "warning_bg": "#FFFBEB",
    "warning_border": "#FDE68A",
    "danger": "#B91C1C",
    "danger_bg": "#FEF2F2",
    "danger_border": "#FECACA",
    "info": "#0369A1",
    "info_bg": "#F0F9FF",
    "info_border": "#BAE6FD",
}

_ENTERPRISE_CSS = """
<style>
/* Base layout & typography */
html, body, [class*="css"] {
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    color: #0F172A;
}

.stApp {
    background-color: #F8FAFC;
}

/* Ensure top bar clears Streamlit's fixed header cleanly */
.block-container {
    padding-top: 3.85rem !important;
    padding-bottom: 2rem !important;
    padding-left: 1.75rem !important;
    padding-right: 1.75rem !important;
    max-width: 1440px;
}

header[data-testid="stHeader"] {
    background-color: rgba(248, 250, 252, 0.92) !important;
    border-bottom: 1px solid #E2E8F0;
}

/* Sidebar styling */
section[data-testid="stSidebar"] {
    background-color: #FFFFFF !important;
    border-right: 1px solid #E2E8F0 !important;
}
section[data-testid="stSidebar"] .block-container {
    padding-top: 0.75rem !important;
    padding-bottom: 0.75rem !important;
    padding-left: 0.85rem !important;
    padding-right: 0.85rem !important;
}

/* Sidebar brand block */
.cf-brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 2px 2px 8px 2px;
    border-bottom: 1px solid #E2E8F0;
    margin-bottom: 8px;
}
.cf-brand-mark {
    width: 28px;
    height: 28px;
    border-radius: 6px;
    background-color: #1D4ED8;
    color: #FFFFFF;
    font-weight: 700;
    font-size: 0.82rem;
    display: flex;
    align-items: center;
    justify-content: center;
    letter-spacing: 0.03em;
    flex-shrink: 0;
}
.cf-brand-title {
    font-size: 0.92rem;
    font-weight: 700;
    color: #0F172A;
    line-height: 1.2;
}
.cf-brand-sub {
    font-size: 0.7rem;
    color: #64748B;
    font-weight: 500;
}

.cf-nav-section {
    font-size: 0.66rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: #64748B;
    margin: 8px 0 2px 4px;
}

/* Sidebar nav buttons */
section[data-testid="stSidebar"] div[data-testid="stButton"] button {
    justify-content: flex-start !important;
    text-align: left !important;
    border-radius: 6px !important;
    padding: 0.3rem 0.55rem !important;
    min-height: 2rem !important;
    font-size: 0.82rem !important;
    font-weight: 500 !important;
    border: 1px solid transparent !important;
    margin-bottom: 0px !important;
}
section[data-testid="stSidebar"] div[data-testid="stButton"] button[kind="secondary"] {
    background-color: transparent !important;
    color: #334155 !important;
}
section[data-testid="stSidebar"] div[data-testid="stButton"] button[kind="secondary"]:hover {
    background-color: #F1F5F9 !important;
    color: #0F172A !important;
}
section[data-testid="stSidebar"] div[data-testid="stButton"] button[kind="primary"] {
    background-color: #EFF6FF !important;
    color: #1D4ED8 !important;
    border-color: #BFDBFE !important;
    font-weight: 600 !important;
}

/* Top bar */
.cf-topbar {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 6px;
    padding: 10px 16px;
    margin-bottom: 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
}
.cf-breadcrumb {
    font-size: 0.8rem;
    color: #64748B;
    font-weight: 500;
}
.cf-breadcrumb strong {
    color: #0F172A;
    font-weight: 600;
}
.cf-topbar-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
}

/* Page header */
.cf-page-header {
    margin-bottom: 14px;
    padding-bottom: 10px;
    border-bottom: 1px solid #E2E8F0;
}
.cf-page-title {
    font-size: 1.38rem;
    font-weight: 700;
    color: #0F172A;
    margin: 0 0 2px 0;
    line-height: 1.25;
}
.cf-page-desc {
    font-size: 0.87rem;
    color: #475569;
    margin: 0;
}

/* KPI Grid (prevents metric clipping across desktop & narrower viewports) */
.cf-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
}
.cf-kpi-card {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 6px;
    padding: 12px 14px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}
.cf-kpi-label {
    font-size: 0.74rem;
    font-weight: 600;
    color: #64748B;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin-bottom: 4px;
}
.cf-kpi-value {
    font-size: 1.24rem;
    font-weight: 700;
    color: #0F172A;
    line-height: 1.25;
    word-break: break-word;
}
.cf-kpi-sub {
    font-size: 0.76rem;
    color: #475569;
    margin-top: 4px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
}

/* Badges */
.cf-badge {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 0.71rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    border: 1px solid transparent;
    white-space: nowrap;
}
.cf-badge-success { background: #ECFDF5; color: #047857; border-color: #A7F3D0; }
.cf-badge-warning { background: #FFFBEB; color: #B45309; border-color: #FDE68A; }
.cf-badge-danger  { background: #FEF2F2; color: #B91C1C; border-color: #FECACA; }
.cf-badge-info    { background: #EFF6FF; color: #1D4ED8; border-color: #BFDBFE; }
.cf-badge-neutral { background: #F1F5F9; color: #475569; border-color: #CBD5E1; }

/* Section containers */
.cf-surface {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 6px;
    padding: 14px 16px;
    margin-bottom: 14px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}
.cf-section-title {
    font-size: 0.94rem;
    font-weight: 600;
    color: #0F172A;
    margin: 0 0 8px 0;
}

/* Provenance strip */
.cf-provenance-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    background-color: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 6px;
    padding: 6px 12px;
    margin-bottom: 12px;
    font-size: 0.76rem;
    color: #475569;
}

/* Integration health grid */
.cf-adapter-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 10px;
    margin-bottom: 14px;
}
.cf-adapter-card {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 6px;
    padding: 10px 12px;
}
.cf-adapter-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 4px;
    font-weight: 600;
    font-size: 0.84rem;
    color: #0F172A;
}
.cf-adapter-detail {
    font-size: 0.74rem;
    color: #64748B;
}

/* Empty state */
.cf-empty {
    background-color: #FFFFFF;
    border: 1px dashed #CBD5E1;
    border-radius: 6px;
    padding: 20px 16px;
    text-align: center;
    color: #475569;
    margin: 8px 0 14px 0;
}
.cf-empty-title {
    font-size: 0.9rem;
    font-weight: 600;
    color: #0F172A;
    margin-bottom: 4px;
}
.cf-empty-msg {
    font-size: 0.81rem;
    color: #64748B;
}

/* Tabs refinement */
.stTabs [data-baseweb="tab-list"] {
    gap: 4px;
    border-bottom: 1px solid #E2E8F0;
}
.stTabs [data-baseweb="tab"] {
    padding: 8px 14px;
    font-size: 0.84rem;
    font-weight: 500;
    color: #475569;
}
.stTabs [aria-selected="true"] {
    color: #1D4ED8 !important;
    font-weight: 600 !important;
}

/* Clean dataframe border */
div[data-testid="stDataFrame"] {
    border: 1px solid #E2E8F0;
    border-radius: 6px;
    overflow: hidden;
}

/* User card in sidebar */
.cf-user-card {
    background-color: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 6px;
    padding: 8px 10px;
    margin-top: 10px;
    margin-bottom: 8px;
}
.cf-user-name {
    font-size: 0.82rem;
    font-weight: 600;
    color: #0F172A;
}
.cf-user-role {
    font-size: 0.73rem;
    color: #475569;
}
</style>
"""


def inject_theme_css() -> None:
    """Inject centralized enterprise design tokens & layout CSS once per run."""
    st.markdown(_ENTERPRISE_CSS, unsafe_allow_html=True)
