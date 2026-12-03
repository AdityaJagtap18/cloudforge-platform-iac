"""Typed validation & context helpers for Helm CLI operations."""

from dataclasses import dataclass
import os
import re
from typing import Optional
import yaml

from src.utils.errors import ValidationError


HELM_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


def validate_helm_release_name(name: str) -> str:
    clean = (name or "").strip()
    if not clean or len(clean) > 53 or not HELM_NAME_RE.match(clean):
        raise ValidationError(
            f"Invalid Helm release name '{name}'. Must match RFC-1123 lowercase label (1-53 chars)."
        )
    return clean


def validate_helm_namespace(ns: str) -> str:
    clean = (ns or "").strip()
    if not clean or len(clean) > 63 or not HELM_NAME_RE.match(clean):
        raise ValidationError(f"Invalid Kubernetes namespace '{ns}'.")
    return clean


def get_active_kube_context(kubeconfig_path: Optional[str] = None) -> Optional[str]:
    path = os.path.expanduser(kubeconfig_path or os.environ.get("KUBECONFIG", "~/.kube/config"))
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f) or {}
        ctx = doc.get("current-context")
        return str(ctx).strip() if ctx else None
    except Exception:
        return None


@dataclass(frozen=True)
class HelmCLIResult:
    command: list
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
