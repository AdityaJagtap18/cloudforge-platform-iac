"""Typed response models for Prometheus HTTP API."""

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class PrometheusQueryResult:
    promql: str
    result_type: str  # vector | matrix | scalar | string
    result: List[Dict[str, Any]] = field(default_factory=list)
    query_duration_ms: float = 0.0
    status: str = "success"
