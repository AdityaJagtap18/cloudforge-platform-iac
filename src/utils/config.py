"""Centralized, typed environment & runtime configuration loader/validator for CloudForge-IaC."""

import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv

from src.utils.errors import ValidationError


DURATION_RE = re.compile(r"^(\d+)([smhd])$")
ALLOWED_ENVIRONMENTS = {"local", "development", "test", "staging", "production"}


def parse_duration_seconds(val: str) -> int:
    """Parse duration strings such as '300s', '15m', '24h', or '7d' into integer seconds."""
    m = DURATION_RE.match((val or "").strip().lower())
    if not m:
        raise ValidationError(f"Invalid duration string '{val}'. Expected e.g. '300s', '15m', '24h'.")
    num, unit = int(m.group(1)), m.group(2)
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return num * mult


def configure_logging(level: Optional[str] = None) -> logging.Logger:
    """Configure structured root/application logging without emitting secret values."""
    log_level = (level or os.environ.get("LOG_LEVEL", "INFO")).upper()
    logger = logging.getLogger("cloudforge")
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":%(message)r}'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(getattr(logging, log_level, logging.INFO))
    return logger


@dataclass(frozen=True)
class CloudForgeSettings:
    """Typed validated configuration snapshot for CloudForge-IaC."""

    environment: str
    profile: str
    db_path: Optional[str]
    data_dir: Optional[str]
    cluster_name: str
    kubeconfig: str
    vault_addr: str
    vault_token: str
    vault_auth_method: str
    vault_token_file: str
    vault_role_id: str
    vault_secret_id: str
    vault_k8s_role: str
    vault_k8s_mount: str
    vault_k8s_token_path: str
    vault_default_lease_ttl_seconds: int
    vault_max_lease_ttl_seconds: int
    transit_kek_configured: bool
    prometheus_url: str
    prometheus_scrape_interval_seconds: int
    prometheus_exporter_host: str
    prometheus_exporter_port: int
    grafana_url: str
    grafana_admin_password: str
    alertmanager_url: str
    chaos_allowed_environments: Tuple[str, ...]
    job_heartbeat_interval_seconds: float
    job_lease_ttl_seconds: float
    reaper_sweep_interval_seconds: float
    streamlit_server_port: int
    log_level: str
    warnings: Tuple[str, ...] = ()

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def is_test(self) -> bool:
        return self.profile == "test"

    def to_masked_dict(self) -> Dict[str, Any]:
        """Return configuration dictionary with all secrets redacted."""
        return {
            "environment": self.environment,
            "profile": self.profile,
            "db_path": self.db_path or "",
            "data_dir": self.data_dir or "",
            "cluster_name": self.cluster_name,
            "kubeconfig": self.kubeconfig,
            "vault_addr": self.vault_addr,
            "vault_auth_method": self.vault_auth_method,
            "vault_token": ConfigService.mask_value(self.vault_token),
            "vault_token_file": self.vault_token_file,
            "vault_role_id": ConfigService.mask_value(self.vault_role_id),
            "vault_secret_id": ConfigService.mask_value(self.vault_secret_id),
            "vault_k8s_role": self.vault_k8s_role,
            "vault_default_lease_ttl_seconds": self.vault_default_lease_ttl_seconds,
            "vault_max_lease_ttl_seconds": self.vault_max_lease_ttl_seconds,
            "transit_kek_configured": self.transit_kek_configured,
            "prometheus_url": self.prometheus_url,
            "prometheus_scrape_interval_seconds": self.prometheus_scrape_interval_seconds,
            "prometheus_exporter_host": self.prometheus_exporter_host,
            "prometheus_exporter_port": self.prometheus_exporter_port,
            "grafana_url": self.grafana_url,
            "grafana_admin_password": ConfigService.mask_value(self.grafana_admin_password),
            "alertmanager_url": self.alertmanager_url,
            "chaos_allowed_environments": ",".join(self.chaos_allowed_environments),
            "job_heartbeat_interval_seconds": self.job_heartbeat_interval_seconds,
            "job_lease_ttl_seconds": self.job_lease_ttl_seconds,
            "reaper_sweep_interval_seconds": self.reaper_sweep_interval_seconds,
            "streamlit_server_port": self.streamlit_server_port,
            "log_level": self.log_level,
        }


class ConfigService:
    """Loads .env configuration, enforces typed validation and production invariants, and redacts secrets."""

    SECRET_KEYS = {"VAULT_TOKEN", "GRAFANA_ADMIN_PASSWORD", "CLOUDFORGE_TRANSIT_KEK", "CLOUDFORGE_ADMIN_PASSWORD"}
    URL_KEYS = {"VAULT_ADDR", "PROMETHEUS_URL", "GRAFANA_URL", "ALERTMANAGER_URL"}

    def __init__(self, env_file: Optional[str] = None, auto_load: bool = True):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.env_file = env_file or os.path.join(repo_root, ".env")
        if auto_load and os.path.exists(self.env_file):
            load_dotenv(self.env_file, override=False)

    @staticmethod
    def _parse_int(key: str, raw: str, min_val: int, max_val: int) -> int:
        try:
            val = int(str(raw).strip())
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"{key} must be an integer (got {raw!r}).") from exc
        if not (min_val <= val <= max_val):
            raise ValidationError(f"{key} must be between {min_val} and {max_val} (got {val}).")
        return val

    @staticmethod
    def _parse_float(key: str, raw: str, min_val: float, max_val: float) -> float:
        try:
            val = float(str(raw).strip())
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"{key} must be a number (got {raw!r}).") from exc
        if not (min_val <= val <= max_val):
            raise ValidationError(f"{key} must be between {min_val} and {max_val} (got {val}).")
        return val

    def load_settings(self, environment_override: Optional[str] = None) -> CloudForgeSettings:
        """Load, type-convert, and validate runtime configuration from env vars and optional .env."""
        if os.path.exists(self.env_file):
            load_dotenv(self.env_file, override=False)

        raw_env = (environment_override or os.environ.get("ENVIRONMENT", "local")).strip().lower()
        if raw_env not in ALLOWED_ENVIRONMENTS:
            raise ValidationError(
                f"Invalid ENVIRONMENT '{raw_env}'. Allowed: {sorted(ALLOWED_ENVIRONMENTS)}."
            )
        profile = raw_env
        normalized_env = "local" if raw_env in {"local", "development", "test"} else raw_env

        vault_addr = os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200").strip()
        prom_url = os.environ.get("PROMETHEUS_URL", "http://localhost:9090").strip()
        graf_url = os.environ.get("GRAFANA_URL", "http://localhost:3000").strip()
        am_url = os.environ.get("ALERTMANAGER_URL", "").strip()

        for k, u in [("VAULT_ADDR", vault_addr), ("PROMETHEUS_URL", prom_url), ("GRAFANA_URL", graf_url)]:
            if not u.startswith(("http://", "https://")):
                raise ValidationError(f"{k} must start with http:// or https://.")
        if am_url and not am_url.startswith(("http://", "https://")):
            raise ValidationError("ALERTMANAGER_URL must start with http:// or https://.")

        default_ttl = parse_duration_seconds(os.environ.get("VAULT_DEFAULT_LEASE_TTL", "300s"))
        max_ttl = parse_duration_seconds(os.environ.get("VAULT_MAX_LEASE_TTL", "24h"))
        if default_ttl <= 0 or max_ttl <= 0:
            raise ValidationError("Vault lease TTL values must be positive.")
        if default_ttl > max_ttl:
            raise ValidationError("VAULT_DEFAULT_LEASE_TTL cannot exceed VAULT_MAX_LEASE_TTL.")

        scrape_interval = parse_duration_seconds(os.environ.get("PROMETHEUS_SCRAPE_INTERVAL", "15s"))
        exporter_port = self._parse_int(
            "PROMETHEUS_EXPORTER_PORT", os.environ.get("PROMETHEUS_EXPORTER_PORT", "9101"), 1, 65535
        )
        streamlit_port = self._parse_int(
            "STREAMLIT_SERVER_PORT", os.environ.get("STREAMLIT_SERVER_PORT", "8501"), 1, 65535
        )
        hb_interval = self._parse_float(
            "JOB_HEARTBEAT_INTERVAL_SECONDS",
            os.environ.get("JOB_HEARTBEAT_INTERVAL_SECONDS", "5.0"),
            0.5,
            300.0,
        )
        job_lease_ttl = self._parse_float(
            "JOB_LEASE_TTL_SECONDS", os.environ.get("JOB_LEASE_TTL_SECONDS", "30.0"), 2.0, 3600.0
        )
        if job_lease_ttl <= hb_interval:
            raise ValidationError("JOB_LEASE_TTL_SECONDS must be strictly greater than JOB_HEARTBEAT_INTERVAL_SECONDS.")
        reaper_interval = self._parse_float(
            "REAPER_SWEEP_INTERVAL_SECONDS",
            os.environ.get("REAPER_SWEEP_INTERVAL_SECONDS", "15.0"),
            0.5,
            3600.0,
        )

        # In production, unsafe default credentials or missing Vault auth must fail explicitly
        vault_auth_method = os.environ.get("VAULT_AUTH_METHOD", "auto").strip().lower()
        if vault_auth_method not in {"auto", "token", "token_file", "kubernetes", "approle"}:
            raise ValidationError(f"Unsupported VAULT_AUTH_METHOD '{vault_auth_method}'.")
        vault_token_file = os.environ.get("VAULT_TOKEN_FILE", "").strip()
        vault_role_id = os.environ.get("VAULT_ROLE_ID", "").strip()
        vault_secret_id = os.environ.get("VAULT_SECRET_ID", "").strip()
        vault_k8s_role = os.environ.get("VAULT_K8S_ROLE", "").strip()
        vault_k8s_mount = os.environ.get("VAULT_K8S_MOUNT", "kubernetes").strip()
        vault_k8s_token_path = os.environ.get(
            "VAULT_K8S_TOKEN_PATH", "/var/run/secrets/kubernetes.io/serviceaccount/token"
        ).strip()

        raw_token_env = os.environ.get("VAULT_TOKEN", "").strip()
        has_non_token_auth = bool(
            (vault_auth_method == "kubernetes" and vault_k8s_role)
            or (vault_auth_method == "approle" and vault_role_id and vault_secret_id)
            or (vault_auth_method == "token_file" and vault_token_file)
            or (
                vault_auth_method == "auto"
                and ((vault_role_id and vault_secret_id) or vault_k8s_role or vault_token_file)
            )
        )
        vault_token = raw_token_env if (profile == "production" or has_non_token_auth) else (raw_token_env or "root")
        graf_pass = os.environ.get("GRAFANA_ADMIN_PASSWORD", "" if profile == "production" else "admin")
        transit_kek = os.environ.get("CLOUDFORGE_TRANSIT_KEK", "").strip()

        warnings: List[str] = []
        if profile == "production":
            if vault_token == "root":
                raise ValidationError("VAULT_TOKEN='root' is forbidden when ENVIRONMENT=production.")
            if vault_auth_method == "token" and not vault_token:
                raise ValidationError("Valid non-root VAULT_TOKEN is required when VAULT_AUTH_METHOD=token in production.")
            if not vault_token and not has_non_token_auth:
                raise ValidationError(
                    "Production requires valid Vault authentication: VAULT_TOKEN, VAULT_TOKEN_FILE, "
                    "AppRole (VAULT_ROLE_ID + VAULT_SECRET_ID), or Kubernetes (VAULT_K8S_ROLE)."
                )
            if not graf_pass or graf_pass == "admin":
                raise ValidationError("Strong GRAFANA_ADMIN_PASSWORD (not 'admin') is required when ENVIRONMENT=production.")
        else:
            if vault_token == "root":
                warnings.append("Using dev VAULT_TOKEN='root' (acceptable in non-production only).")
            if graf_pass == "admin":
                warnings.append("Using dev GRAFANA_ADMIN_PASSWORD='admin' (acceptable in non-production only).")

        chaos_envs = tuple(
            e.strip().lower()
            for e in os.environ.get("CHAOS_ALLOWED_ENVIRONMENTS", "local,staging").split(",")
            if e.strip()
        )

        return CloudForgeSettings(
            environment=normalized_env,
            profile=profile,
            db_path=os.environ.get("CLOUDFORGE_DB_PATH") or None,
            data_dir=os.environ.get("CLOUDFORGE_DATA_DIR") or None,
            cluster_name=os.environ.get("CLUSTER_NAME", "cloudforge-dev").strip(),
            kubeconfig=os.environ.get("KUBECONFIG", "~/.kube/config").strip(),
            vault_addr=vault_addr,
            vault_token=vault_token,
            vault_auth_method=vault_auth_method,
            vault_token_file=vault_token_file,
            vault_role_id=vault_role_id,
            vault_secret_id=vault_secret_id,
            vault_k8s_role=vault_k8s_role,
            vault_k8s_mount=vault_k8s_mount,
            vault_k8s_token_path=vault_k8s_token_path,
            vault_default_lease_ttl_seconds=default_ttl,
            vault_max_lease_ttl_seconds=max_ttl,
            transit_kek_configured=bool(transit_kek),
            prometheus_url=prom_url,
            prometheus_scrape_interval_seconds=scrape_interval,
            prometheus_exporter_host=os.environ.get("PROMETHEUS_EXPORTER_HOST", "127.0.0.1").strip(),
            prometheus_exporter_port=exporter_port,
            grafana_url=graf_url,
            grafana_admin_password=graf_pass,
            alertmanager_url=am_url,
            chaos_allowed_environments=chaos_envs,
            job_heartbeat_interval_seconds=hb_interval,
            job_lease_ttl_seconds=job_lease_ttl,
            reaper_sweep_interval_seconds=reaper_interval,
            streamlit_server_port=streamlit_port,
            log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
            warnings=tuple(warnings),
        )

    def get_runtime_settings(self, environment_override: Optional[str] = None) -> Dict[str, Any]:
        """Return redacted dictionary view of validated typed settings plus warnings."""
        settings = self.load_settings(environment_override=environment_override)
        out = settings.to_masked_dict()
        out["warnings"] = list(settings.warnings)
        return out

    @staticmethod
    def mask_value(val: str) -> str:
        if not val:
            return ""
        return ("****" + val[-4:]) if len(val) > 4 else "****"
