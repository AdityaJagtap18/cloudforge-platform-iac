"""
Shared HashiCorp Vault client builder & lease revocation helper for CloudForge-IaC.
Supports Token, Token File (Vault Agent Injector), Kubernetes ServiceAccount JWT, and AppRole.
Never logs tokens, JWTs, or secret IDs.
"""

import logging
import os
from typing import Optional

import hvac
from hvac import exceptions as hvac_exc
import requests

from src.utils.config import CloudForgeSettings
from src.utils.errors import ExternalIntegrationError


logger = logging.getLogger("cloudforge.vault")


class VaultAuthError(ExternalIntegrationError):
    """Raised when Vault credentials/authentication are missing, invalid, or rejected (401/403)."""

    def __init__(self, message: str):
        super().__init__(message)


class VaultTransientError(ExternalIntegrationError):
    """Raised on network timeouts, connection failures, or transient 5xx responses from Vault."""

    def __init__(self, message: str):
        super().__init__(message)


def _read_secret_file(path: str) -> str:
    expanded = os.path.expanduser(path)
    try:
        with open(expanded, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError as exc:
        raise VaultAuthError(f"Unable to read Vault credential file '{expanded}': {exc}") from exc


def resolve_vault_auth_method(settings: Optional[CloudForgeSettings] = None) -> str:
    """Resolve effective Vault authentication method without exposing credential values."""
    configured = (
        (settings.vault_auth_method if settings else os.environ.get("VAULT_AUTH_METHOD", "auto"))
        .strip()
        .lower()
    )
    if configured != "auto":
        return configured

    role_id = settings.vault_role_id if settings else os.environ.get("VAULT_ROLE_ID", "").strip()
    secret_id = settings.vault_secret_id if settings else os.environ.get("VAULT_SECRET_ID", "").strip()
    if role_id and secret_id:
        return "approle"

    k8s_role = settings.vault_k8s_role if settings else os.environ.get("VAULT_K8S_ROLE", "").strip()
    k8s_jwt_path = (
        settings.vault_k8s_token_path
        if settings
        else os.environ.get("VAULT_K8S_TOKEN_PATH", "/var/run/secrets/kubernetes.io/serviceaccount/token").strip()
    )
    vault_token = settings.vault_token if settings else os.environ.get("VAULT_TOKEN", "").strip()
    if k8s_role and os.path.exists(os.path.expanduser(k8s_jwt_path)) and not vault_token:
        return "kubernetes"

    token_file = settings.vault_token_file if settings else os.environ.get("VAULT_TOKEN_FILE", "").strip()
    if token_file and os.path.exists(os.path.expanduser(token_file)) and not vault_token:
        return "token_file"
    if not vault_token and os.path.exists("/home/vault/.token"):
        return "token_file"

    return "token"


def build_authenticated_vault_client(
    vault_addr: str,
    settings: Optional[CloudForgeSettings] = None,
    timeout: float = 1.5,
    authenticate: bool = True,
) -> hvac.Client:
    """Construct and optionally authenticate an hvac.Client using the configured mechanism."""
    method = resolve_vault_auth_method(settings)
    client = hvac.Client(url=vault_addr.rstrip("/"), timeout=timeout)

    if not authenticate:
        token = settings.vault_token if settings else os.environ.get("VAULT_TOKEN", "").strip()
        if token:
            client.token = token
        return client

    try:
        if method == "token":
            token = (settings.vault_token if settings else os.environ.get("VAULT_TOKEN", "")).strip()
            if not token:
                raise VaultAuthError("Vault token authentication selected, but VAULT_TOKEN is empty.")
            client.token = token
            return client

        if method == "token_file":
            token_path = (
                settings.vault_token_file
                if (settings and settings.vault_token_file)
                else os.environ.get("VAULT_TOKEN_FILE", "/home/vault/.token")
            ).strip()
            token = _read_secret_file(token_path)
            if not token:
                raise VaultAuthError(f"Vault token file '{token_path}' is empty.")
            client.token = token
            return client

        if method == "approle":
            role_id = (settings.vault_role_id if settings else os.environ.get("VAULT_ROLE_ID", "")).strip()
            secret_id = (settings.vault_secret_id if settings else os.environ.get("VAULT_SECRET_ID", "")).strip()
            if not role_id or not secret_id:
                raise VaultAuthError("Vault AppRole authentication requires VAULT_ROLE_ID and VAULT_SECRET_ID.")
            resp = client.auth.approle.login(role_id=role_id, secret_id=secret_id)
            tok = ((resp or {}).get("auth") or {}).get("client_token")
            if not tok:
                raise VaultAuthError("Vault AppRole login succeeded without returning a client_token.")
            client.token = tok
            return client

        if method == "kubernetes":
            k8s_role = (settings.vault_k8s_role if settings else os.environ.get("VAULT_K8S_ROLE", "")).strip()
            k8s_mount = (
                settings.vault_k8s_mount if settings else os.environ.get("VAULT_K8S_MOUNT", "kubernetes")
            ).strip()
            k8s_jwt_path = (
                settings.vault_k8s_token_path
                if settings
                else os.environ.get("VAULT_K8S_TOKEN_PATH", "/var/run/secrets/kubernetes.io/serviceaccount/token")
            ).strip()
            if not k8s_role:
                raise VaultAuthError("Vault Kubernetes authentication requires VAULT_K8S_ROLE.")
            jwt = _read_secret_file(k8s_jwt_path)
            if not jwt:
                raise VaultAuthError(f"Kubernetes service account JWT file '{k8s_jwt_path}' is empty.")
            resp = client.auth.kubernetes.login(role=k8s_role, jwt=jwt, mount_point=k8s_mount)
            tok = ((resp or {}).get("auth") or {}).get("client_token")
            if not tok:
                raise VaultAuthError("Vault Kubernetes auth login succeeded without returning a client_token.")
            client.token = tok
            return client

        raise VaultAuthError(f"Unsupported Vault authentication method '{method}'.")
    except VaultAuthError:
        raise
    except (hvac_exc.Forbidden, hvac_exc.Unauthorized, hvac_exc.InvalidRequest) as exc:
        raise VaultAuthError(f"Vault authentication rejected via method '{method}': {type(exc).__name__}") from exc
    except (requests.RequestException, hvac_exc.VaultError) as exc:
        raise VaultTransientError(f"Vault communication error during '{method}' auth: {type(exc).__name__}") from exc


def revoke_lease_with_configured_auth(
    vault_addr: str,
    lease_id: str,
    settings: Optional[CloudForgeSettings] = None,
    timeout: float = 1.5,
) -> None:
    """Revoke a Vault lease using the configured Vault authentication method and hvac client."""
    client = build_authenticated_vault_client(vault_addr, settings=settings, timeout=timeout, authenticate=True)
    try:
        client.sys.revoke_lease(lease_id=lease_id)
    except (hvac_exc.Forbidden, hvac_exc.Unauthorized) as exc:
        raise VaultAuthError(f"Vault lease revocation unauthorized/forbidden: {type(exc).__name__}") from exc
    except hvac_exc.VaultError as exc:
        status = getattr(exc, "status_code", None)
        if status in (401, 403):
            raise VaultAuthError(f"Vault HTTP {status} authorization error while revoking lease.") from exc
        raise VaultTransientError(f"Vault error while revoking lease: {type(exc).__name__}") from exc
    except requests.RequestException as exc:
        raise VaultTransientError(f"Vault HTTP/network error while revoking lease: {type(exc).__name__}") from exc
