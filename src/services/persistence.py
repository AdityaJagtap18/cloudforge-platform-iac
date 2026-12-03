"""
SQLite WAL persistence, schema migrations, RBAC seed, hash-chained audit trail,
external Transit KEK key-wrapping, and operation lock management for CloudForge-IaC.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import sqlite3
import time
import uuid
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.utils.errors import (
    AuthenticationError,
    AuthorizationError,
    ConcurrencyLockError,
    ValidationError,
)
from src.utils.provenance import utc_now_iso


SECRET_KEY_PATTERN = ("password", "token", "secret", "plaintext", "credential", "private_key", "kek")

ROLE_PERMISSIONS_SEED: Dict[str, Tuple[str, List[str]]] = {
    "Platform Administrator": (
        "Full platform administration, infrastructure lifecycle, user & config management.",
        [
            "dashboard:read", "monitoring:read", "topology:read",
            "terraform:read", "terraform:plan", "terraform:apply", "terraform:destroy",
            "k8s:read", "helm:read", "hpa:simulate", "k8s:write", "helm:deploy", "helm:rollback",
            "helm:uninstall_prod", "hpa:write", "node:drain",
            "vault:status", "vault:lease:read_all", "vault:lease:revoke_any",
            "vault:lease:issue_basic", "vault:lease:issue_privileged",
            "vault:transit:encrypt", "vault:transit:decrypt",
            "alerts:ack_silence", "chaos:execute", "benchmark:run",
            "audit:read", "users:manage", "config:manage", "system:maintain",
        ],
    ),
    "SRE / Infrastructure Operator": (
        "Infrastructure provisioning, Kubernetes/Helm deployments, alerting, and allowlisted chaos.",
        [
            "dashboard:read", "monitoring:read", "topology:read",
            "terraform:read", "terraform:plan", "terraform:apply",
            "k8s:read", "helm:read", "hpa:simulate", "k8s:write", "helm:deploy", "helm:rollback",
            "hpa:write", "node:drain", "vault:status",
            "alerts:ack_silence", "chaos:execute", "benchmark:run", "audit:read",
        ],
    ),
    "Security / Vault Operator": (
        "Vault secret leasing, policies, Transit encryption/decryption/rotation, and full audit review.",
        [
            "dashboard:read", "monitoring:read", "topology:read", "k8s:read", "helm:read",
            "vault:status", "vault:lease:read_all", "vault:lease:revoke_any",
            "vault:lease:issue_basic", "vault:lease:issue_privileged",
            "vault:transit:encrypt", "vault:transit:decrypt", "vault:transit:rotate", "vault:policy:write",
            "alerts:ack_silence", "audit:read",
        ],
    ),
    "Developer": (
        "Self-service application DB credentials (readonly/app_worker), Transit encrypt, and read-only telemetry.",
        [
            "dashboard:read", "monitoring:read", "topology:read",
            "k8s:read", "helm:read", "hpa:simulate",
            "vault:status", "vault:lease:issue_basic", "vault:transit:encrypt",
        ],
    ),
    "Monitoring Observer": (
        "Read-only visibility across dashboards, metrics, Grafana panels, topology, and SLA benchmarks.",
        [
            "dashboard:read", "monitoring:read", "topology:read",
            "k8s:read", "helm:read", "hpa:simulate",
        ],
    ),
}

# Local development accounts seeded ONLY when password hashes are absent (never plaintext in DB)
LOCAL_DEV_SEED_USERS = [
    ("admin", "admin@cloudforge.internal", "CloudForgeAdmin#2026", "Platform Administrator"),
    ("sre", "sre@cloudforge.internal", "CloudForgeSRE#2026", "SRE / Infrastructure Operator"),
    ("secop", "secop@cloudforge.internal", "CloudForgeSecOp#2026", "Security / Vault Operator"),
    ("developer", "dev@cloudforge.internal", "CloudForgeDev#2026", "Developer"),
    ("observer", "observer@cloudforge.internal", "CloudForgeObs#2026", "Monitoring Observer"),
]


def scrub_secrets(obj: Any) -> Any:
    """Recursively redact sensitive keys before persisting audit/log metadata."""
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(pat in kl for pat in SECRET_KEY_PATTERN):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = scrub_secrets(v)
        return cleaned
    if isinstance(obj, list):
        return [scrub_secrets(i) for i in obj]
    return obj


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    salt_bytes = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 120_000)
    return f"pbkdf2_sha256${base64.b64encode(salt_bytes).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        alg, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if alg != "pbkdf2_sha256":
            return False
        salt_bytes = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 120_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


class CloudForgeStore:
    """SQLite WAL persistence manager implementing the 21-table CloudForge v2.1 schema."""

    def __init__(self, db_path: Optional[str] = None, data_dir: Optional[str] = None):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.data_dir = os.path.abspath(data_dir or os.path.join(repo_root, "data"))
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.abspath(db_path or os.path.join(self.data_dir, "cloudforge.db"))
        self.plan_dir = os.path.join(self.data_dir, "tf_plans")
        os.makedirs(self.plan_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.plan_dir, 0o700)
        except OSError:
            pass
        self.kek_file = os.path.join(self.data_dir, ".transit_kek")
        self.worker_id = str(uuid.uuid4())
        self.worker_host = socket.gethostname()
        self.initialize()

    @contextmanager
    def connect(self, immediate: bool = False):
        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        try:
            if immediate:
                conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _load_or_create_kek(self) -> Tuple[int, bytes]:
        env_kek = os.environ.get("CLOUDFORGE_TRANSIT_KEK", "").strip()
        if env_kek:
            raw = base64.b64decode(env_kek)
            if len(raw) != 32:
                raise ValidationError("CLOUDFORGE_TRANSIT_KEK must decode to exactly 32 bytes.")
            ver = 1
            if os.path.exists(self.kek_file):
                with open(self.kek_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if data.get("key_b64") == base64.b64encode(raw).decode("ascii"):
                    ver = int(data.get("version", 1))
            return ver, raw
        if os.path.exists(self.kek_file):
            with open(self.kek_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return int(data["version"]), base64.b64decode(data["key_b64"])
        raw = secrets.token_bytes(32)
        fd = os.open(self.kek_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "key_b64": base64.b64encode(raw).decode("ascii")}, f)
        return 1, raw

    def wrap_dek(self, dek: bytes, key_version: int) -> Tuple[int, str]:
        kek_ver, kek = self._load_or_create_kek()
        nonce = secrets.token_bytes(12)
        aad = f"kek:{kek_ver}:dek:{key_version}".encode("utf-8")
        ct = AESGCM(kek).encrypt(nonce, dek, aad)
        return kek_ver, base64.b64encode(nonce + ct).decode("ascii")

    def unwrap_dek(self, wrapped_b64: str, kek_ver: int, key_version: int) -> bytes:
        cur_ver, kek = self._load_or_create_kek()
        if cur_ver != kek_ver:
            raise ValidationError(f"KEK version mismatch (expected v{kek_ver}, active v{cur_ver}).")
        raw = base64.b64decode(wrapped_b64)
        nonce, ct = raw[:12], raw[12:]
        aad = f"kek:{kek_ver}:dek:{key_version}".encode("utf-8")
        return AESGCM(kek).decrypt(nonce, ct, aad)

    def rotate_transit_kek(self, new_kek_b64: str, old_kek_b64: Optional[str] = None) -> Dict[str, Any]:
        """Atomically unwrap all DEKs in vault_transit_keys with old KEK and re-wrap under new 256-bit KEK.

        Supports resuming an interrupted rotation where some DEKs are already on target kek_version
        and others remain on old_kek_version. Verifies decryption of every DEK after rewrapping.
        """
        try:
            new_kek = base64.b64decode((new_kek_b64 or "").strip(), validate=True)
        except Exception as exc:
            raise ValidationError("new_kek_b64 must be valid base64.") from exc
        if len(new_kek) != 32:
            raise ValidationError("New Transit KEK must decode to exactly 32 bytes (256 bits).")

        normalized_new_b64 = base64.b64encode(new_kek).decode("ascii")
        cur_ver, cur_kek = self._load_or_create_kek()
        if old_kek_b64:
            try:
                old_kek = base64.b64decode(old_kek_b64.strip(), validate=True)
            except Exception as exc:
                raise ValidationError("old_kek_b64 must be valid base64.") from exc
            if len(old_kek) != 32:
                raise ValidationError("Old Transit KEK must decode to exactly 32 bytes.")
        else:
            old_kek = cur_kek

        with self.connect(immediate=True) as conn:
            in_prog = conn.execute(
                "SELECT * FROM transit_kek_rotations WHERE status = 'IN_PROGRESS' ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            rows = conn.execute(
                "SELECT id, key_name, version, kek_version, wrapped_dek_b64 FROM vault_transit_keys ORDER BY version ASC"
            ).fetchall()

            was_resumed = in_prog is not None
            if in_prog is not None:
                rotation_id = in_prog["rotation_id"]
                old_ver_recorded = int(in_prog["old_kek_version"])
                target_kek_ver = int(in_prog["new_kek_version"])
            else:
                distinct_vers = sorted({int(r["kek_version"]) for r in rows})
                max_kek_ver = max(distinct_vers + [cur_ver])
                if len(distinct_vers) > 1:
                    # Partial rotation detected directly from rows without journal entry
                    was_resumed = True
                    old_ver_recorded = distinct_vers[0]
                    target_kek_ver = max_kek_ver
                else:
                    old_ver_recorded = cur_ver
                    target_kek_ver = max_kek_ver + 1
                rotation_id = str(uuid.uuid4())
                conn.execute(
                    """
                    INSERT INTO transit_kek_rotations (
                        rotation_id, old_kek_version, new_kek_version, total_keys, rewrapped_keys, status, started_at
                    ) VALUES (?, ?, ?, ?, 0, 'IN_PROGRESS', ?)
                    """,
                    (rotation_id, old_ver_recorded, target_kek_ver, len(rows), utc_now_iso()),
                )

            if was_resumed and old_kek == new_kek:
                raise ValidationError(
                    "old_kek_b64 must be provided to unwrap remaining legacy DEKs when resuming an interrupted rotation."
                )

            rewrapped_count = 0
            verified_count = 0
            for row in rows:
                raw = base64.b64decode(row["wrapped_dek_b64"])
                nonce, ct = raw[:12], raw[12:]
                row_kek_ver = int(row["kek_version"])

                if row_kek_ver == target_kek_ver:
                    # Already rotated; verify new KEK decrypts cleanly
                    aad_cur = f"kek:{target_kek_ver}:dek:{row['version']}".encode("utf-8")
                    try:
                        AESGCM(new_kek).decrypt(nonce, ct, aad_cur)
                    except Exception as exc:
                        raise ValidationError(
                            f"Verification failed on already-rotated DEK '{row['key_name']}' v{row['version']}."
                        ) from exc
                    verified_count += 1
                    continue

                aad_old = f"kek:{row_kek_ver}:dek:{row['version']}".encode("utf-8")
                try:
                    dek_plain = AESGCM(old_kek).decrypt(nonce, ct, aad_old)
                except Exception as exc:
                    raise ValidationError(
                        f"Failed to unwrap DEK '{row['key_name']}' v{row['version']} with provided KEK."
                    ) from exc

                nonce_new = secrets.token_bytes(12)
                aad_new = f"kek:{target_kek_ver}:dek:{row['version']}".encode("utf-8")
                ct_new = AESGCM(new_kek).encrypt(nonce_new, dek_plain, aad_new)
                wrapped_new = base64.b64encode(nonce_new + ct_new).decode("ascii")

                # Verify decryption with new KEK before writing
                raw_check = base64.b64decode(wrapped_new)
                verified_plain = AESGCM(new_kek).decrypt(raw_check[:12], raw_check[12:], aad_new)
                if verified_plain != dek_plain:
                    raise ValidationError(f"Post-rewrap verification mismatch for DEK '{row['key_name']}'.")

                conn.execute(
                    "UPDATE vault_transit_keys SET kek_version = ?, wrapped_dek_b64 = ? WHERE id = ?",
                    (target_kek_ver, wrapped_new, row["id"]),
                )
                rewrapped_count += 1
                verified_count += 1

            conn.execute(
                """
                UPDATE transit_kek_rotations
                SET rewrapped_keys = ?, status = 'COMPLETED', completed_at = ?
                WHERE rotation_id = ?
                """,
                (verified_count, utc_now_iso(), rotation_id),
            )

            tmp_kek_path = f"{self.kek_file}.tmp.{os.getpid()}"
            fd = os.open(tmp_kek_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"version": target_kek_ver, "key_b64": normalized_new_b64}, f)
            os.replace(tmp_kek_path, self.kek_file)
            if os.environ.get("CLOUDFORGE_TRANSIT_KEK"):
                os.environ["CLOUDFORGE_TRANSIT_KEK"] = normalized_new_b64

        return {
            "rotation_id": rotation_id,
            "old_kek_version": old_ver_recorded,
            "new_kek_version": target_kek_ver,
            "rewrapped_dek_count": rewrapped_count,
            "verified_dek_count": verified_count,
            "resumed": was_resumed,
        }

    def initialize(self) -> Dict[str, Any]:
        """Create the 21 application tables + schema_migrations + triggers, seed RBAC, and recover stale jobs."""
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS roles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    description TEXT NOT NULL,
                    is_system INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS permissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT UNIQUE NOT NULL,
                    domain TEXT NOT NULL,
                    description TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS role_permissions (
                    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
                    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
                    PRIMARY KEY (role_id, permission_id)
                );
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role_id INTEGER NOT NULL REFERENCES roles(id),
                    is_active INTEGER NOT NULL DEFAULT 1,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL,
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );
                CREATE TABLE IF NOT EXISTS user_sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    token_hash TEXT UNIQUE NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS system_configs (
                    key TEXT PRIMARY KEY,
                    value_text TEXT NOT NULL,
                    is_secret INTEGER NOT NULL DEFAULT 0,
                    category TEXT NOT NULL,
                    updated_by TEXT REFERENCES users(id),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS terraform_state_metadata (
                    id TEXT PRIMARY KEY,
                    environment TEXT UNIQUE NOT NULL,
                    backend_type TEXT NOT NULL,
                    serial INTEGER NOT NULL DEFAULT 0,
                    lineage TEXT NOT NULL,
                    state_sha256 TEXT NOT NULL,
                    resource_count INTEGER NOT NULL DEFAULT 0,
                    sanitized_outputs_json TEXT NOT NULL,
                    simulated_resources_json TEXT NOT NULL,
                    needs_reconciliation INTEGER NOT NULL DEFAULT 0,
                    provenance TEXT NOT NULL,
                    last_synced_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS terraform_plans (
                    plan_id TEXT PRIMARY KEY,
                    state_id TEXT REFERENCES terraform_state_metadata(id),
                    environment TEXT NOT NULL,
                    plan_file_path TEXT NOT NULL,
                    plan_sha256 TEXT NOT NULL,
                    base_serial INTEGER NOT NULL,
                    node_count INTEGER NOT NULL,
                    diff_summary_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_by TEXT REFERENCES users(id),
                    created_at TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS infra_deployments (
                    id TEXT PRIMARY KEY,
                    environment TEXT NOT NULL,
                    status TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    initiated_by TEXT REFERENCES users(id),
                    started_at TEXT NOT NULL,
                    completed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS terraform_executions (
                    id TEXT PRIMARY KEY,
                    deployment_id TEXT REFERENCES infra_deployments(id),
                    state_id TEXT REFERENCES terraform_state_metadata(id),
                    plan_id TEXT REFERENCES terraform_plans(plan_id),
                    environment TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    duration_seconds REAL NOT NULL,
                    provenance TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    initiated_by TEXT REFERENCES users(id),
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kubernetes_clusters (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    environment TEXT UNIQUE NOT NULL,
                    api_endpoint TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    node_count INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    nodes_snapshot_json TEXT NOT NULL,
                    quotas_json TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    last_synced_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS helm_releases (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT NOT NULL REFERENCES kubernetes_clusters(id),
                    deployment_id TEXT REFERENCES infra_deployments(id),
                    release_name TEXT NOT NULL,
                    chart_name TEXT NOT NULL,
                    chart_version TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    previous_revision INTEGER,
                    environment TEXT NOT NULL,
                    values_merged_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    deployed_by TEXT REFERENCES users(id),
                    deployed_at TEXT NOT NULL,
                    UNIQUE (cluster_id, release_name, revision)
                );
                CREATE TABLE IF NOT EXISTS vault_policies (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    policy_hcl TEXT NOT NULL,
                    allowed_db_roles_json TEXT NOT NULL,
                    max_ttl_seconds INTEGER NOT NULL,
                    updated_by TEXT REFERENCES users(id),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vault_transit_keys (
                    id TEXT PRIMARY KEY,
                    key_name TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    kek_version INTEGER NOT NULL,
                    algorithm TEXT NOT NULL,
                    wrapped_dek_b64 TEXT NOT NULL,
                    is_active_encrypt INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT REFERENCES users(id),
                    created_at TEXT NOT NULL,
                    UNIQUE (key_name, version)
                );
                CREATE TABLE IF NOT EXISTS vault_leases (
                    lease_id TEXT PRIMARY KEY,
                    role_name TEXT NOT NULL,
                    policy_id TEXT REFERENCES vault_policies(id),
                    db_username TEXT NOT NULL,
                    issued_by TEXT REFERENCES users(id),
                    ttl_seconds INTEGER NOT NULL,
                    max_ttl_seconds INTEGER NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    status TEXT NOT NULL,
                    revocation_attempts INTEGER NOT NULL DEFAULT 0,
                    last_revocation_error TEXT,
                    next_retry_at REAL,
                    revoked_at TEXT,
                    revocation_preview_sql TEXT,
                    provenance TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS monitoring_alerts (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT REFERENCES kubernetes_clusters(id),
                    alert_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    metric_name TEXT NOT NULL,
                    current_value TEXT NOT NULL,
                    threshold TEXT NOT NULL,
                    source_state TEXT NOT NULL,
                    ack_state TEXT NOT NULL DEFAULT 'UNACKNOWLEDGED',
                    silence_state TEXT NOT NULL DEFAULT 'NONE',
                    alertmanager_silence_id TEXT,
                    silence_expires_at REAL,
                    provenance TEXT NOT NULL,
                    acknowledged_by TEXT REFERENCES users(id),
                    ack_note TEXT,
                    acknowledged_at TEXT,
                    fired_at TEXT NOT NULL,
                    resolved_at TEXT,
                    UNIQUE (cluster_id, alert_name)
                );
                CREATE TABLE IF NOT EXISTS metric_samples (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT REFERENCES kubernetes_clusters(id),
                    timestamp TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    cluster_cpu_pct REAL NOT NULL,
                    available_replicas INTEGER NOT NULL,
                    desired_replicas INTEGER NOT NULL,
                    active_vault_leases INTEGER NOT NULL,
                    min_vault_lease_ttl_seconds INTEGER NOT NULL,
                    node_memory_pct REAL NOT NULL,
                    p99_latency_ms REAL NOT NULL,
                    http_requests_total INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS background_jobs (
                    id TEXT PRIMARY KEY,
                    job_type TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    resource_lock_key TEXT,
                    status TEXT NOT NULL,
                    progress_pct INTEGER NOT NULL DEFAULT 0,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    parent_job_id TEXT REFERENCES background_jobs(id),
                    pre_operation_snapshot_json TEXT,
                    result_json TEXT,
                    error_message TEXT,
                    worker_id TEXT NOT NULL,
                    worker_host TEXT NOT NULL,
                    owner_pid INTEGER NOT NULL,
                    child_pgid INTEGER,
                    heartbeat_at REAL NOT NULL,
                    lease_expires_at REAL NOT NULL,
                    initiated_by TEXT REFERENCES users(id),
                    created_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE TABLE IF NOT EXISTS operation_locks (
                    lock_key TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL REFERENCES background_jobs(id),
                    owner_user_id TEXT REFERENCES users(id),
                    worker_id TEXT NOT NULL,
                    worker_host TEXT NOT NULL,
                    owner_pid INTEGER NOT NULL,
                    acquired_at REAL NOT NULL,
                    heartbeat_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chaos_experiments (
                    id TEXT PRIMARY KEY,
                    job_id TEXT REFERENCES background_jobs(id),
                    scenario_type TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    pre_experiment_state_json TEXT NOT NULL,
                    mutations_applied_json TEXT NOT NULL,
                    injected_fault TEXT NOT NULL,
                    failover_mechanism TEXT NOT NULL,
                    measured_rto_seconds REAL NOT NULL,
                    rpo_records_lost INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    cleanup_verified INTEGER NOT NULL DEFAULT 0,
                    initiated_by TEXT REFERENCES users(id),
                    executed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor_id TEXT REFERENCES users(id),
                    actor_username TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_id TEXT,
                    outcome TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_event_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
                BEFORE UPDATE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'audit_events is append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
                BEFORE DELETE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'audit_events is append-only');
                END;
                """
            )
            self._apply_migrations(conn)
            self._validate_schema_compatibility(conn)
            self._seed_rbac_and_defaults(conn)
        recovered = self.recover_stale_jobs()
        status = self.get_migration_status()
        return {
            "schema_version": status["current_version"],
            "applied_migrations": status["applied_versions"],
            "recovered_jobs_count": recovered,
        }

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, column_ddl: str) -> None:
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_ddl}")

    def _apply_migrations(self, conn: sqlite3.Connection) -> List[str]:
        """Run ordered, idempotent versioned schema migrations preserving existing data."""
        self._ensure_column(conn, "schema_migrations", "description", "TEXT DEFAULT ''")
        applied = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        newly_applied: List[str] = []

        ordered_migrations = [
            (
                "v2.1.0",
                "Baseline 21-table schema and immutable audit triggers",
                lambda c: None,
            ),
            (
                "v2.1.1",
                "Job fencing tokens, queue/execution timestamps, PID-reuse tracking, and resumable KEK rotation journal",
                self._migrate_v2_1_1,
            ),
            (
                "v2.1.2",
                "Operational indexes for lease reaper and job recovery plus integration health snapshot cache",
                self._migrate_v2_1_2,
            ),
        ]

        for ver, desc, fn in ordered_migrations:
            if ver in applied:
                continue
            fn(conn)
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?)",
                (ver, utc_now_iso(), desc),
            )
            newly_applied.append(ver)
        return newly_applied

    def _migrate_v2_1_1(self, conn: sqlite3.Connection) -> None:
        self._ensure_column(conn, "background_jobs", "fencing_token", "INTEGER NOT NULL DEFAULT 1")
        self._ensure_column(conn, "background_jobs", "queued_at", "REAL")
        self._ensure_column(conn, "background_jobs", "started_at", "REAL")
        self._ensure_column(conn, "background_jobs", "retry_count", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column(conn, "background_jobs", "recovery_attempts", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column(conn, "background_jobs", "worker_start_time_ticks", "TEXT")
        self._ensure_column(conn, "operation_locks", "fencing_token", "INTEGER NOT NULL DEFAULT 1")
        self._ensure_column(conn, "operation_locks", "worker_start_time_ticks", "TEXT")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS transit_kek_rotations (
                rotation_id TEXT PRIMARY KEY,
                old_kek_version INTEGER NOT NULL,
                new_kek_version INTEGER NOT NULL,
                total_keys INTEGER NOT NULL,
                rewrapped_keys INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT
            )
            """
        )

    def _migrate_v2_1_2(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS integration_health_cache (
                name TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                health_state TEXT NOT NULL,
                detail TEXT NOT NULL,
                checked_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_jobs_status_lease ON background_jobs(status, lease_expires_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_leases_status_exp ON vault_leases(status, expires_at)")

    def _validate_schema_compatibility(self, conn: sqlite3.Connection) -> None:
        required_tables = {
            "schema_migrations", "roles", "permissions", "role_permissions", "users",
            "user_sessions", "system_configs", "terraform_state_metadata", "terraform_plans",
            "infra_deployments", "terraform_executions", "kubernetes_clusters", "helm_releases",
            "vault_policies", "vault_transit_keys", "vault_leases", "monitoring_alerts",
            "metric_samples", "background_jobs", "operation_locks", "chaos_experiments",
            "audit_events", "transit_kek_rotations", "integration_health_cache",
        }
        present = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        missing = sorted(required_tables - present)
        if missing:
            raise ValidationError(f"Database schema incompatible; missing tables: {missing}")

        job_cols = {r["name"] for r in conn.execute("PRAGMA table_info(background_jobs)").fetchall()}
        for col in ("fencing_token", "worker_start_time_ticks", "recovery_attempts"):
            if col not in job_cols:
                raise ValidationError(f"background_jobs missing required migrated column '{col}'.")

    def get_migration_status(self) -> Dict[str, Any]:
        with self.connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT version, applied_at, description FROM schema_migrations ORDER BY version ASC"
                ).fetchall()
            ]
            self._validate_schema_compatibility(conn)
        versions = [r["version"] for r in rows]
        return {
            "current_version": versions[-1] if versions else "unknown",
            "applied_versions": versions,
            "migrations": rows,
            "compatible": True,
        }

    def _seed_rbac_and_defaults(self, conn: sqlite3.Connection) -> None:
        now = utc_now_iso()
        all_perms = set()
        for _, (_, perms) in ROLE_PERMISSIONS_SEED.items():
            all_perms.update(perms)

        for perm_code in sorted(all_perms):
            domain = perm_code.split(":")[0]
            conn.execute(
                "INSERT OR IGNORE INTO permissions (code, domain, description) VALUES (?, ?, ?)",
                (perm_code, domain, f"Permission {perm_code}"),
            )

        for role_name, (desc, perms) in ROLE_PERMISSIONS_SEED.items():
            conn.execute(
                "INSERT OR IGNORE INTO roles (name, description, is_system) VALUES (?, ?, 1)",
                (role_name, desc),
            )
            role_id = conn.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()["id"]
            for p_code in perms:
                p_id = conn.execute("SELECT id FROM permissions WHERE code = ?", (p_code,)).fetchone()["id"]
                conn.execute(
                    "INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)",
                    (role_id, p_id),
                )

        # Seed local users only when users table is empty
        user_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if user_count == 0:
            for uname, email, pw, role_name in LOCAL_DEV_SEED_USERS:
                role_id = conn.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()["id"]
                conn.execute(
                    """
                    INSERT INTO users (id, username, email, password_hash, role_id, is_active, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (str(uuid.uuid4()), uname, email, hash_password(pw), role_id, now),
                )

        # Default Vault policy
        pol_count = conn.execute("SELECT COUNT(*) AS c FROM vault_policies").fetchone()["c"]
        if pol_count == 0:
            conn.execute(
                """
                INSERT INTO vault_policies (id, name, policy_hcl, allowed_db_roles_json, max_ttl_seconds, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    "platform-read-policy",
                    'path "secret/data/*" {\n  capabilities = ["read"]\n}\npath "transit/encrypt/platform-data-key" {\n  capabilities = ["update"]\n}',
                    json.dumps(["readonly", "app_worker", "reporting_analytics"]),
                    86400,
                    now,
                ),
            )

        # Default Transit DEK v1 (wrapped by external KEK)
        key_count = conn.execute("SELECT COUNT(*) AS c FROM vault_transit_keys").fetchone()["c"]
        if key_count == 0:
            dek = secrets.token_bytes(32)
            kek_ver, wrapped = self.wrap_dek(dek, 1)
            conn.execute(
                """
                INSERT INTO vault_transit_keys (id, key_name, version, kek_version, algorithm, wrapped_dek_b64, is_active_encrypt, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (str(uuid.uuid4()), "platform-data-key", 1, kek_ver, "AES-256-GCM", wrapped, now),
            )

        # Seed default adapter configs if absent
        defaults = [
            ("adapter_mode_terraform", "local_simulated", 0, "adapters"),
            ("adapter_mode_k8s_helm", "local_simulated", 0, "adapters"),
            ("adapter_mode_vault", "local_simulated", 0, "adapters"),
            ("adapter_mode_prometheus", "local_simulated", 0, "adapters"),
            ("chaos_allowed_environments", "local,staging", 0, "chaos"),
            ("terraform_plan_ttl_seconds", "900", 0, "terraform"),
            ("vault_default_lease_ttl", os.environ.get("VAULT_DEFAULT_LEASE_TTL", "300s"), 0, "vault"),
            ("vault_max_lease_ttl", os.environ.get("VAULT_MAX_LEASE_TTL", "24h"), 0, "vault"),
            ("vault_addr", os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200"), 0, "vault"),
            ("prometheus_url", os.environ.get("PROMETHEUS_URL", "http://localhost:9090"), 0, "monitoring"),
            ("grafana_url", os.environ.get("GRAFANA_URL", "http://localhost:3000"), 0, "monitoring"),
        ]
        for k, v, is_sec, cat in defaults:
            conn.execute(
                "INSERT OR IGNORE INTO system_configs (key, value_text, is_secret, category, updated_at) VALUES (?, ?, ?, ?, ?)",
                (k, v, is_sec, cat, now),
            )

    @staticmethod
    def get_process_start_ticks(pid: int) -> Optional[str]:
        """Read Linux /proc/<pid>/stat field 22 (starttime ticks) and reject zombie processes."""
        stat_path = f"/proc/{int(pid)}/stat"
        try:
            with open(stat_path, "r", encoding="utf-8") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen == -1:
                return None
            fields = raw[rparen + 2 :].split()
            if len(fields) <= 19:
                return None
            state = fields[0]
            if state == "Z":
                return None
            return fields[19]
        except OSError:
            return None

    @staticmethod
    def _is_pid_alive_on_host(
        pid: int, worker_host: str, expected_start_ticks: Optional[str] = None
    ) -> bool:
        if worker_host != socket.gethostname():
            return True  # Cannot verify remote host PID locally; rely on lease_expires_at
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

        # Reject zombies and detect OS PID reuse when start ticks were recorded
        stat_path = f"/proc/{int(pid)}/stat"
        if os.path.exists(stat_path):
            actual_ticks = CloudForgeStore.get_process_start_ticks(pid)
            if actual_ticks is None:
                return False
            if expected_start_ticks and actual_ticks != expected_start_ticks:
                return False
        return True

    def recover_stale_jobs(self) -> int:
        """
        Safely recover crashed jobs: ONLY recover if lease_expires_at expired AND OS process
        is dead or PID-reused. Uses atomic fencing_token CAS to prevent duplicate recovery.
        Executes durable crash compensation for Terraform (needs_reconciliation) and Chaos experiments.
        """
        now = time.time()
        recovered = 0
        recovered_ids: List[Tuple[str, str]] = []
        with self.connect(immediate=True) as conn:
            running = conn.execute(
                """
                SELECT id, resource_lock_key, worker_host, owner_pid, worker_start_time_ticks,
                       fencing_token, lease_expires_at, job_type, pre_operation_snapshot_json
                FROM background_jobs WHERE status IN ('RUNNING', 'CANCEL_REQUESTED', 'RECOVERY_PENDING')
                """
            ).fetchall()
            for row in running:
                if row["lease_expires_at"] >= now:
                    continue
                if self._is_pid_alive_on_host(
                    row["owner_pid"], row["worker_host"], row["worker_start_time_ticks"]
                ):
                    continue

                cur = conn.execute(
                    """
                    UPDATE background_jobs
                    SET status = 'INTERRUPTED',
                        recovery_attempts = recovery_attempts + 1,
                        fencing_token = fencing_token + 1,
                        error_message = ?,
                        finished_at = ?
                    WHERE id = ? AND status IN ('RUNNING', 'CANCEL_REQUESTED', 'RECOVERY_PENDING') AND fencing_token = ?
                    """,
                    (
                        "Worker heartbeat expired and OS process is no longer alive; durable compensation applied.",
                        utc_now_iso(),
                        row["id"],
                        row["fencing_token"],
                    ),
                )
                if cur.rowcount != 1:
                    continue

                snapshot: Dict[str, Any] = {}
                if row["pre_operation_snapshot_json"]:
                    try:
                        snapshot = json.loads(row["pre_operation_snapshot_json"]) or {}
                    except Exception:
                        snapshot = {}

                # Durable compensation: Terraform crashes flag state for drift reconciliation
                if row["job_type"].startswith("terraform_"):
                    env = snapshot.get("environment")
                    if not env and row["resource_lock_key"] and ":" in row["resource_lock_key"]:
                        env = row["resource_lock_key"].split(":", 1)[1]
                    if env:
                        conn.execute(
                            "UPDATE terraform_state_metadata SET needs_reconciliation = 1 WHERE environment = ?",
                            (env,),
                        )

                # Durable compensation: Chaos crashes restore recorded delta & cluster nodes if uncleaned
                if row["job_type"] == "chaos_experiment":
                    env = snapshot.get("environment")
                    if not env and row["resource_lock_key"] and ":" in row["resource_lock_key"]:
                        env = row["resource_lock_key"].split(":", 1)[1]
                    if env and snapshot.get("nodes"):
                        conn.execute(
                            "UPDATE kubernetes_clusters SET nodes_snapshot_json = ?, last_synced_at = ? WHERE environment = ?",
                            (json.dumps(snapshot["nodes"]), utc_now_iso(), env),
                        )
                    conn.execute(
                        """
                        UPDATE chaos_experiments
                        SET status = 'INTERRUPTED_RECOVERED', cleanup_verified = 1
                        WHERE job_id = ? AND status NOT IN ('SLA_MET', 'SLA_BREACHED', 'INTERRUPTED_RECOVERED')
                        """,
                        (row["id"],),
                    )

                if row["resource_lock_key"]:
                    conn.execute(
                        "DELETE FROM operation_locks WHERE lock_key = ? AND job_id = ?",
                        (row["resource_lock_key"], row["id"]),
                    )
                recovered += 1
                recovered_ids.append((row["id"], row["job_type"]))
            # Clean expired locks whose job is no longer active
            conn.execute(
                """
                DELETE FROM operation_locks
                WHERE expires_at < ? AND job_id NOT IN (
                    SELECT id FROM background_jobs WHERE status IN ('RUNNING', 'CANCEL_REQUESTED', 'PENDING', 'RETRY_PENDING')
                )
                """,
                (now,),
            )
        for jid, jtype in recovered_ids:
            self.record_audit_event(
                None,
                "system_recovery",
                "System",
                "jobs",
                "JOB_CRASH_RECOVERED",
                "SUCCESS",
                "LOCAL_SIMULATED",
                resource_id=jid,
                details={"job_type": jtype},
            )
        return recovered

    def acquire_lock(self, lock_key: str, job_id: str, owner_user_id: Optional[str], ttl_seconds: int = 600) -> None:
        now = time.time()
        with self.connect(immediate=True) as conn:
            existing = conn.execute("SELECT lock_key, job_id, expires_at FROM operation_locks WHERE lock_key = ?", (lock_key,)).fetchone()
            if existing and existing["expires_at"] > now:
                raise ConcurrencyLockError(f"Operation lock '{lock_key}' is currently held by job {existing['job_id'][:8]}.")
            conn.execute("DELETE FROM operation_locks WHERE lock_key = ?", (lock_key,))
            conn.execute(
                """
                INSERT INTO operation_locks (lock_key, job_id, owner_user_id, worker_id, worker_host, owner_pid, acquired_at, heartbeat_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (lock_key, job_id, owner_user_id, self.worker_id, self.worker_host, os.getpid(), now, now, now + ttl_seconds),
            )

    def release_lock(self, lock_key: str, job_id: str) -> None:
        with self.connect(immediate=True) as conn:
            conn.execute("DELETE FROM operation_locks WHERE lock_key = ? AND job_id = ?", (lock_key, job_id))

    def record_audit_event(
        self,
        actor_id: Optional[str],
        actor_username: str,
        actor_role: str,
        domain: str,
        action: str,
        outcome: str,
        provenance: str,
        resource_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> str:
        event_id = str(uuid.uuid4())
        ts = utc_now_iso()
        clean_details = scrub_secrets(details or {})
        details_json = json.dumps(clean_details, sort_keys=True)
        with self.connect(immediate=True) as conn:
            prev = conn.execute("SELECT event_hash FROM audit_events ORDER BY rowid DESC LIMIT 1").fetchone()
            prev_hash = prev["event_hash"] if prev else ("0" * 64)
            canonical = f"{prev_hash}|{event_id}|{ts}|{actor_username}|{actor_role}|{domain}|{action}|{resource_id or ''}|{outcome}|{provenance}|{details_json}"
            event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_events (id, timestamp, actor_id, actor_username, actor_role, domain, action, resource_id, outcome, provenance, details_json, prev_event_hash, event_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, ts, actor_id, actor_username, actor_role, domain, action, resource_id, outcome, provenance, details_json, prev_hash, event_hash),
            )
        return event_id

    def verify_audit_hash_chain(self) -> Dict[str, Any]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY rowid ASC").fetchall()
        expected_prev = "0" * 64
        for idx, r in enumerate(rows):
            if r["prev_event_hash"] != expected_prev:
                return {"chain_valid": False, "checked_events": idx + 1, "broken_event_id": r["id"]}
            canonical = f"{r['prev_event_hash']}|{r['id']}|{r['timestamp']}|{r['actor_username']}|{r['actor_role']}|{r['domain']}|{r['action']}|{r['resource_id'] or ''}|{r['outcome']}|{r['provenance']}|{r['details_json']}"
            calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if calc != r["event_hash"]:
                return {"chain_valid": False, "checked_events": idx + 1, "broken_event_id": r["id"]}
            expected_prev = r["event_hash"]
        return {"chain_valid": True, "checked_events": len(rows), "broken_event_id": None}

    def run_maintenance(self) -> Dict[str, Any]:
        """Run PRAGMA integrity_check, export safe DB backup (excluding .tfplan/KEK), and prune expired rows."""
        now = time.time()
        backup_dir = os.path.join(self.data_dir, "backups")
        os.makedirs(backup_dir, exist_ok=True)
        backup_path = os.path.join(backup_dir, f"cloudforge_{int(now)}.backup.db")

        with self.connect() as conn:
            integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            # Online SQLite backup excludes data/tf_plans/ and .transit_kek
            dest = sqlite3.connect(backup_path)
            try:
                conn.backup(dest)
            finally:
                dest.close()

        # Prune expired binary .tfplan files
        plans_cleaned = 0
        if os.path.exists(self.plan_dir):
            for fname in os.listdir(self.plan_dir):
                if fname.endswith(".tfplan"):
                    fpath = os.path.join(self.plan_dir, fname)
                    if os.path.getmtime(fpath) < now - 900:
                        os.remove(fpath)
                        plans_cleaned += 1

        with self.connect(immediate=True) as conn:
            s_del = conn.execute("DELETE FROM user_sessions WHERE expires_at < ?", (now - 7 * 86400,)).rowcount
            j_del = conn.execute(
                "DELETE FROM background_jobs WHERE status IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'INTERRUPTED') AND created_at < datetime('now', '-30 days')"
            ).rowcount
            a_del = conn.execute(
                "DELETE FROM monitoring_alerts WHERE source_state = 'RESOLVED' AND resolved_at < datetime('now', '-90 days')"
            ).rowcount
            m_del = conn.execute(
                "DELETE FROM metric_samples WHERE timestamp < datetime('now', '-7 days')"
            ).rowcount

        return {
            "integrity": integrity,
            "backup_path": backup_path,
            "plans_cleaned": plans_cleaned,
            "rows_pruned": {"sessions": s_del, "jobs": j_del, "alerts": a_del, "metric_samples": m_del},
        }
