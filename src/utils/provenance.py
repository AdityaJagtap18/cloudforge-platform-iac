"""Execution provenance envelope enforcing explicit LIVE vs SIMULATED vs CACHED vs HYPOTHETICAL labeling."""

from datetime import datetime, timezone
from typing import Any, Dict, Optional

VALID_PROVENANCES = {
    "LIVE_MEASURED",
    "LOCAL_SIMULATED",
    "CACHED",
    "HYPOTHETICAL_ESTIMATE",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def wrap_provenance(
    data: Any,
    provenance: str,
    source: str,
    stale_after_seconds: Optional[int] = 30,
    collected_at: Optional[str] = None,
    is_stale: bool = False,
) -> Dict[str, Any]:
    """Wrap payload in a canonical ProvenanceEnvelope."""
    if provenance not in VALID_PROVENANCES:
        raise ValueError(f"Unsupported provenance tag: {provenance}")
    return {
        "provenance": provenance,
        "source": source,
        "collected_at": collected_at or utc_now_iso(),
        "stale_after_seconds": stale_after_seconds,
        "is_stale": is_stale,
        "data": data,
    }
