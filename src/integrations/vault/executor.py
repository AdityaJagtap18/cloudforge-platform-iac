"""
Real HashiCorp Vault hvac executor supporting Token, TokenFile, Kubernetes JWT,
and AppRole auth via CloudForge's shared VaultClient factory.
Never logs tokens, passwords, or KV secret contents.
"""

from typing import Any, Dict, List, Optional

from hvac import exceptions as hvac_exc
import requests

from src.integrations.vault.models import redact_token_metadata, validate_kv_path
from src.utils.config import CloudForgeSettings
from src.utils.vault_client import (
    VaultAuthError,
    VaultTransientError,
    build_authenticated_vault_client,
    resolve_vault_auth_method,
)


class VaultHvacExecutor:
    """Safely executes hvac operations with timeout/auth-error classification."""

    def __init__(self, settings: Optional[CloudForgeSettings] = None, timeout_s: float = 2.0):
        self.settings = settings
        self.timeout_s = timeout_s

    def _handle_hvac_exc(self, op: str, exc: Exception) -> None:
        if isinstance(exc, (VaultAuthError, VaultTransientError)):
            raise exc
        if isinstance(exc, (hvac_exc.Forbidden, hvac_exc.Unauthorized)):
            raise VaultAuthError(f"Vault denied/unauthorized during {op}: {type(exc).__name__}") from exc
        if isinstance(exc, hvac_exc.InvalidRequest):
            raise VaultAuthError(f"Vault invalid request or expired credential during {op}: {type(exc).__name__}") from exc
        if isinstance(exc, (requests.RequestException, hvac_exc.VaultDown, hvac_exc.VaultError)):
            raise VaultTransientError(f"Vault unavailable during {op}: {type(exc).__name__}") from exc
        raise VaultTransientError(f"Vault error during {op}: {type(exc).__name__}") from exc

    def read_health(self, vault_addr: str) -> Dict[str, Any]:
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=False
        )
        try:
            resp = client.sys.read_health_status(method="GET")
            if isinstance(resp, dict):
                return {"status_code": 200, "sealed": bool(resp.get("sealed", False)), "initialized": bool(resp.get("initialized", True)), "version": resp.get("version")}
            code = getattr(resp, "status_code", 200)
            body = {}
            try:
                body = resp.json() if hasattr(resp, "json") else {}
            except Exception:
                body = {}
            return {
                "status_code": code,
                "sealed": code == 503 or bool(body.get("sealed", False)),
                "initialized": code != 501 and bool(body.get("initialized", True)),
                "version": body.get("version"),
            }
        except Exception as exc:
            self._handle_hvac_exc("sys.read_health_status", exc)

    def lookup_self_token(self, vault_addr: str) -> Dict[str, Any]:
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            raw = client.auth.token.lookup_self()
            meta = redact_token_metadata(raw)
            meta["auth_method"] = resolve_vault_auth_method(self.settings)
            return meta
        except Exception as exc:
            self._handle_hvac_exc("auth.token.lookup_self", exc)

    def list_secrets_engines(self, vault_addr: str) -> List[str]:
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            raw = client.sys.list_mounted_secrets_engines()
            data = (raw or {}).get("data") or raw or {}
            mounts = []
            for path, info in sorted(data.items()):
                if isinstance(info, dict) and "type" in info:
                    mounts.append(f"{path.rstrip('/')} ({info.get('type')})")
            return mounts
        except Exception as exc:
            self._handle_hvac_exc("sys.list_mounted_secrets_engines", exc)

    def kv_v2_read(self, vault_addr: str, mount_point: str, path: str) -> Dict[str, Any]:
        clean = validate_kv_path(path)
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            res = client.secrets.kv.v2.read_secret_version(path=clean, mount_point=mount_point)
            inner = (res or {}).get("data") or {}
            return {
                "path": clean,
                "mount_point": mount_point,
                "secret_data": dict(inner.get("data") or {}),
                "metadata": dict(inner.get("metadata") or {}),
            }
        except Exception as exc:
            self._handle_hvac_exc("kv.v2.read", exc)

    def kv_v2_write(self, vault_addr: str, mount_point: str, path: str, secret_dict: Dict[str, Any]) -> Dict[str, Any]:
        clean = validate_kv_path(path)
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            res = client.secrets.kv.v2.create_or_update_secret(path=clean, secret=secret_dict, mount_point=mount_point)
            meta = (res or {}).get("data") or {}
            return {"path": clean, "mount_point": mount_point, "version": meta.get("version"), "created_time": meta.get("created_time")}
        except Exception as exc:
            self._handle_hvac_exc("kv.v2.write", exc)

    def lookup_lease(self, vault_addr: str, lease_id: str) -> Dict[str, Any]:
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            res = client.sys.read_lease(lease_id=lease_id)
            return dict((res or {}).get("data") or res or {})
        except Exception as exc:
            self._handle_hvac_exc("sys.read_lease", exc)

    def renew_lease(self, vault_addr: str, lease_id: str, increment: int) -> Dict[str, Any]:
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            res = client.sys.renew_lease(lease_id=lease_id, increment=int(increment))
            return dict(res or {})
        except Exception as exc:
            self._handle_hvac_exc("sys.renew_lease", exc)

    def revoke_lease(self, vault_addr: str, lease_id: str) -> None:
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            client.sys.revoke_lease(lease_id=lease_id)
        except Exception as exc:
            self._handle_hvac_exc("sys.revoke_lease", exc)

    def transit_status(self, vault_addr: str, key_name: str = "platform-data-key") -> Dict[str, Any]:
        client = build_authenticated_vault_client(
            vault_addr=vault_addr, settings=self.settings, timeout=self.timeout_s, authenticate=True
        )
        try:
            res = client.secrets.transit.read_key(name=key_name)
            data = dict((res or {}).get("data") or {})
            return {
                "name": data.get("name", key_name),
                "type": data.get("type", "aes256-gcm96"),
                "latest_version": data.get("latest_version", 1),
                "supports_encryption": data.get("supports_encryption", True),
                "supports_decryption": data.get("supports_decryption", True),
            }
        except Exception as exc:
            self._handle_hvac_exc("transit.read_key", exc)
