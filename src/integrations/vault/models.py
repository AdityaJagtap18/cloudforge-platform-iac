"""Validation & secret-sanitization models for VaultAdapter."""

import re
from typing import Any, Dict

from src.utils.errors import ValidationError


KV_PATH_RE = re.compile(r"^[a-zA-Z0-9/_-]{1,128}$")
LEASE_ID_RE = re.compile(r"^[a-zA-Z0-9/_.-]{3,180}$")


def validate_kv_path(path: str) -> str:
    clean = (path or "").strip().strip("/")
    if not clean or ".." in clean or not KV_PATH_RE.match(clean):
        raise ValidationError(f"Invalid Vault KV-v2 path '{path}'.")
    return clean


def redact_token_metadata(raw_data: Dict[str, Any]) -> Dict[str, Any]:
    """Return safe token metadata excluding token id, accessor secrets, or entity secret fields."""
    data = dict((raw_data or {}).get("data") or raw_data or {})
    return {
        "display_name": data.get("display_name", "vault-token"),
        "policies": list(data.get("policies") or []),
        "ttl": int(data.get("ttl") or 0),
        "creation_ttl": int(data.get("creation_ttl") or 0),
        "expire_time": data.get("expire_time"),
        "renewable": bool(data.get("renewable", False)),
        "orphan": bool(data.get("orphan", False)),
        "type": data.get("type", "service"),
    }
