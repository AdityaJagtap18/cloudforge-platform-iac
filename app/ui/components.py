"""Reusable enterprise UI primitives for CloudForge-IaC."""

import html
from typing import Any, Callable, Dict, List, Optional
import streamlit as st
from src.utils.errors import CloudForgeError


PROVENANCE_TONE = {
    "LIVE_MEASURED": "success",
    "LOCAL_SIMULATED": "info",
    "CACHED": "warning",
    "HYPOTHETICAL_ESTIMATE": "neutral",
}

STATUS_TONE = {
    "CONNECTED": "success",
    "AVAILABLE": "success",
    "LIVE": "success",
    "HEALTHY": "success",
    "OPERATIONAL": "success",
    "SUCCEEDED": "success",
    "DEPLOYED": "success",
    "ACTIVE": "success",
    "SLA_MET": "success",
    "RESOLVED": "success",
    "IN_SYNC": "success",
    "APPLIED": "success",
    "READY": "success",
    "LOCAL_SIMULATED": "info",
    "SIMULATED": "info",
    "PENDING": "info",
    "RUNNING": "info",
    "CANCEL_REQUESTED": "warning",
    "RETRY_PENDING": "warning",
    "RECOVERY_PENDING": "warning",
    "ACKNOWLEDGED": "info",
    "SILENCED": "info",
    "REVOCATION_PENDING": "warning",
    "CACHED": "warning",
    "DEGRADED": "warning",
    "EXPIRED": "warning",
    "INTERRUPTED": "warning",
    "INTERRUPTED_RECOVERED": "warning",
    "DRIFT_DETECTED": "warning",
    "NOT_INSTALLED": "warning",
    "MISCONFIGURED": "danger",
    "UNAVAILABLE": "neutral",
    "NOT_DEPLOYED": "neutral",
    "REVOKED": "neutral",
    "CANCELLED": "neutral",
    "SUPERSEDED": "neutral",
    "UNACKNOWLEDGED": "neutral",
    "NONE": "neutral",
    "FAILED": "danger",
    "UNREACHABLE": "danger",
    "CRITICAL": "danger",
    "FIRING": "danger",
    "SLA_BREACHED": "danger",
    "REVOCATION_FAILED": "danger",
    "CLEANUP_FAILED": "danger",
    "DENIED": "danger",
}


def _render_html(raw: str) -> None:
    """Strip indentation & blank lines so CommonMark never parses multi-card HTML as <pre><code>."""
    compact = "".join(line.strip() for line in raw.splitlines())
    st.markdown(compact, unsafe_allow_html=True)


def badge_html(label: str, tone: Optional[str] = None) -> str:
    resolved = tone or STATUS_TONE.get(str(label).upper(), PROVENANCE_TONE.get(str(label), "neutral"))
    safe_label = html.escape(str(label))
    return f'<span class="cf-badge cf-badge-{resolved}">{safe_label}</span>'


def render_top_bar(
    section: str,
    page_title: str,
    environment: str,
    username: str,
    role_name: str,
    firing_alerts_count: int,
    live_connected_count: int,
    total_adapters: int,
) -> None:
    env_badge = badge_html(environment.upper(), "warning" if environment == "production" else "info")
    conn_tone = "success" if live_connected_count == total_adapters else ("warning" if live_connected_count > 0 else "neutral")
    conn_badge = badge_html(f"Live Integrations: {live_connected_count}/{total_adapters}", conn_tone)
    alert_tone = "danger" if firing_alerts_count > 0 else "success"
    alert_label = f"{firing_alerts_count} Firing Alert(s)" if firing_alerts_count > 0 else "0 Alerts"
    alert_badge = badge_html(alert_label, alert_tone)
    user_badge = badge_html(f"{username} · {role_name}", "neutral")

    _render_html(
        f"""
        <div class="cf-topbar">
          <div class="cf-breadcrumb">CloudForge / {html.escape(section)} / <strong>{html.escape(page_title)}</strong></div>
          <div class="cf-topbar-meta">
            {env_badge}
            {conn_badge}
            {alert_badge}
            {user_badge}
          </div>
        </div>
        """
    )


def render_page_header(title: str, description: str, status_label: Optional[str] = None) -> None:
    badge = f" &nbsp;{badge_html(status_label)}" if status_label else ""
    _render_html(
        f"""
        <div class="cf-page-header">
          <div class="cf-page-title">{html.escape(title)}{badge}</div>
          <p class="cf-page-desc">{html.escape(description)}</p>
        </div>
        """
    )


def render_kpi_row(items: List[Dict[str, Any]]) -> None:
    """Render responsive, non-clipping enterprise KPI cards."""
    cards = []
    for item in items:
        label = html.escape(str(item["label"]))
        value = html.escape(str(item["value"]))
        subtext = html.escape(str(item.get("subtext", "")))
        prov = item.get("provenance")
        prov_html = badge_html(prov, PROVENANCE_TONE.get(prov, "neutral")) if prov else ""
        cards.append(
            f'<div class="cf-kpi-card">'
            f'<div class="cf-kpi-label">{label}</div>'
            f'<div class="cf-kpi-value">{value}</div>'
            f'<div class="cf-kpi-sub"><span>{subtext}</span>{prov_html}</div>'
            f'</div>'
        )
    _render_html(f'<div class="cf-kpi-grid">{"".join(cards)}</div>')


def render_provenance_bar(envelope: Dict[str, Any], extra_note: str = "") -> None:
    prov = envelope.get("provenance", "LOCAL_SIMULATED")
    source = html.escape(str(envelope.get("source", "unknown")))
    collected_at = html.escape(str(envelope.get("collected_at", "")))
    stale_tag = f" &nbsp;{badge_html('STALE', 'warning')}" if envelope.get("is_stale") else ""
    note_html = f"<span>{html.escape(extra_note)}</span>" if extra_note else ""
    _render_html(
        f'<div class="cf-provenance-bar">'
        f'<div>{badge_html(prov)}{stale_tag} &nbsp;Source: <code>{source}</code></div>'
        f'<div>{note_html} &nbsp;Collected: <code>{collected_at}</code></div>'
        f'</div>'
    )


def render_integration_strip(adapters: Dict[str, Dict[str, Any]]) -> None:
    cards = []
    for name, info in adapters.items():
        status = info.get("health_state") or info.get("status", "UNAVAILABLE")
        mode = info.get("mode", "local_simulated")
        detail = html.escape(str(info.get("detail", "")))
        cards.append(
            f'<div class="cf-adapter-card">'
            f'<div class="cf-adapter-head">'
            f'<span>{html.escape(name.title())}</span>'
            f'{badge_html(status)}'
            f'</div>'
            f'<div class="cf-adapter-detail">Mode: <code>{html.escape(mode)}</code> · {detail}</div>'
            f'</div>'
        )
    _render_html(f'<div class="cf-adapter-grid">{"".join(cards)}</div>')


def render_empty_state(title: str, message: str) -> None:
    _render_html(
        f'<div class="cf-empty">'
        f'<div class="cf-empty-title">{html.escape(title)}</div>'
        f'<div class="cf-empty-msg">{html.escape(message)}</div>'
        f'</div>'
    )


def render_error_banner(err: Exception) -> None:
    if isinstance(err, CloudForgeError):
        st.error(f"[{err.code}] {err.user_message}")
    else:
        st.error(f"Operation failed: {type(err).__name__}: {err}")


def render_log_viewer(content: str, language: str = "text", title: Optional[str] = None) -> None:
    if title:
        st.caption(title)
    st.code(content, language=language)


def render_flash_message() -> None:
    msg = st.session_state.pop("flash_message", None)
    if not msg:
        return
    level = msg.get("level", "success")
    text = msg.get("text", "")
    if level == "success":
        st.success(text)
    elif level == "warning":
        st.warning(text)
    elif level == "error":
        st.error(text)
    else:
        st.info(text)


def set_flash(text: str, level: str = "success") -> None:
    st.session_state["flash_message"] = {"level": level, "text": text}


@st.dialog("Confirm Operation")
def confirm_destructive_dialog(
    title: str,
    consequence: str,
    require_typed_text: Optional[str],
    on_confirm: Callable[[], None],
) -> None:
    """Reusable confirmation modal for destructive or privileged operations."""
    st.markdown(f"**{title}**")
    st.warning(consequence)
    typed_ok = True
    if require_typed_text:
        entered = st.text_input(
            f"Type `{require_typed_text}` to confirm",
            key=f"dlg_confirm_input_{title}",
        )
        typed_ok = entered == require_typed_text

    c1, c2 = st.columns(2)
    with c1:
        if st.button("Cancel", width="stretch", key=f"dlg_cancel_{title}"):
            st.rerun()
    with c2:
        if st.button(
            "Confirm Execution",
            type="primary",
            disabled=not typed_ok,
            width="stretch",
            key=f"dlg_ok_{title}",
        ):
            on_confirm()
            st.rerun()
