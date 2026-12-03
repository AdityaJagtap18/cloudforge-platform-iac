"""Typed Kubernetes validation & workload safety helpers."""

import re

from src.utils.errors import AuthorizationError, ValidationError


K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
PROTECTED_SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "vault-system"}
PROTECTED_WORKLOAD_PREFIXES = ("coredns", "kube-apiserver", "etcd", "kube-scheduler", "kube-controller-manager")


def validate_k8s_identifier(val: str, kind: str = "resource") -> str:
    clean = (val or "").strip()
    if not clean or len(clean) > 253 or not K8S_NAME_RE.match(clean):
        raise ValidationError(f"Invalid Kubernetes {kind} identifier '{val}'.")
    return clean


def ensure_not_critical_system_workload(namespace: str, pod_or_workload_name: str) -> None:
    ns = (namespace or "").strip().lower()
    name = (pod_or_workload_name or "").strip().lower()
    if ns in PROTECTED_SYSTEM_NAMESPACES or name.startswith(PROTECTED_WORKLOAD_PREFIXES):
        raise AuthorizationError(
            f"Safety block: deleting critical system workload '{namespace}/{pod_or_workload_name}' is forbidden."
        )
