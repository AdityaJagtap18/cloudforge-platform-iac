"""Typed models and workspace validation helpers for the Terraform adapter."""

from dataclasses import dataclass, field
import re
from typing import Any, Dict, List

from src.utils.errors import ValidationError


WORKSPACE_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
SENSITIVE_OUTPUT_KEYS = ("password", "token", "secret", "private_key", "credential", "key")


def validate_workspace_name(name: str) -> str:
    clean = (name or "").strip()
    if not WORKSPACE_NAME_RE.match(clean):
        raise ValidationError(
            f"Invalid Terraform workspace '{name}'. Must match {WORKSPACE_NAME_RE.pattern}."
        )
    return clean


@dataclass(frozen=True)
class TerraformCLIResult:
    command: List[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False


def sanitize_terraform_state_payload(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Strip sensitive values from terraform show -json output before returning or auditing."""
    if not isinstance(raw, dict):
        return {}
    cleaned = dict(raw)
    values = cleaned.get("values")
    if isinstance(values, dict):
        new_values = dict(values)
        outputs = new_values.get("outputs")
        if isinstance(outputs, dict):
            redacted_outputs = {}
            for k, v in outputs.items():
                entry = dict(v) if isinstance(v, dict) else {"value": v}
                if entry.get("sensitive") or any(s in k.lower() for s in SENSITIVE_OUTPUT_KEYS):
                    entry["value"] = "[REDACTED_SENSITIVE]"
                redacted_outputs[k] = entry
            new_values["outputs"] = redacted_outputs
        cleaned["values"] = new_values
    return cleaned
