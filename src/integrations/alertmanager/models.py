"""Typed helpers for Alertmanager grouping, filtering, and silence payloads."""

from datetime import datetime, timezone
from typing import Any, Dict, List


def utc_rfc3339_offset(minutes: int = 0) -> str:
    ts = datetime.now(timezone.utc).timestamp() + int(minutes) * 60
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def group_alerts(alerts: List[Dict[str, Any]], group_by: str = "severity") -> Dict[str, List[Dict[str, Any]]]:
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for a in alerts:
        key = str(a.get(group_by) or (a.get("labels") or {}).get(group_by) or "other")
        grouped.setdefault(key, []).append(a)
    return grouped
