"""
Independent background TTL expiry, REVOCATION_PENDING retry, and dead-worker
background_job recovery daemon for CloudForge-IaC.
"""

import logging
import threading
import time
import uuid
from typing import Any, Callable, Dict, Optional

from src.services.persistence import CloudForgeStore
from src.utils.config import CloudForgeSettings
from src.utils.provenance import utc_now_iso
from src.utils.vault_client import (
    VaultAuthError,
    VaultTransientError,
    revoke_lease_with_configured_auth,
)


logger = logging.getLogger("cloudforge.reaper")


class LeaseReaperWorker:
    """Periodically sweeps expired Vault leases, retries REVOCATION_PENDING, and recovers dead-worker jobs."""

    MAX_REVOCATION_ATTEMPTS = 10
    BASE_BACKOFF_SECONDS = 15

    def __init__(
        self,
        store: CloudForgeStore,
        vault_mode_fn: Callable[[], str],
        vault_addr_fn: Callable[[], str],
        interval_seconds: float = 15.0,
        revoke_http_fn: Optional[Callable[[str, str], None]] = None,
        settings: Optional[CloudForgeSettings] = None,
    ):
        self.store = store
        self.vault_mode_fn = vault_mode_fn
        self.vault_addr_fn = vault_addr_fn
        self.interval_seconds = float(interval_seconds)
        self.settings = settings
        self.revoke_http_fn = revoke_http_fn or self._configured_vault_revoke
        self._stop_event = threading.Event()
        self._sweep_lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

        # Reaper observability & health telemetry
        self._health_lock = threading.Lock()
        self.last_sweep_at: Optional[str] = None
        self.last_success_at: Optional[str] = None
        self.consecutive_failures: int = 0
        self.total_sweeps: int = 0
        self.total_sweep_failures: int = 0
        self.last_error: Optional[str] = None

    def _configured_vault_revoke(self, vault_addr: str, lease_id: str) -> None:
        revoke_lease_with_configured_auth(
            vault_addr=vault_addr,
            lease_id=lease_id,
            settings=self.settings,
            timeout=1.5,
        )

    def get_health(self) -> Dict[str, Any]:
        """Return reaper thread liveness and sweep failure telemetry."""
        with self._health_lock:
            return {
                "running": bool(self._thread and self._thread.is_alive()),
                "healthy": self.consecutive_failures == 0,
                "interval_seconds": self.interval_seconds,
                "last_sweep_at": self.last_sweep_at,
                "last_success_at": self.last_success_at,
                "consecutive_failures": self.consecutive_failures,
                "total_sweeps": self.total_sweeps,
                "total_sweep_failures": self.total_sweep_failures,
                "last_error": self.last_error,
            }

    def sweep_once(self) -> Dict[str, int]:
        """Run one atomic sweep over expired Vault leases, REVOCATION_PENDING entries, and dead-worker jobs."""
        with self._sweep_lock:
            sweep_ts = utc_now_iso()
            with self._health_lock:
                self.last_sweep_at = sweep_ts
                self.total_sweeps += 1

            try:
                now = time.time()
                mode = self.vault_mode_fn()
                vault_addr = self.vault_addr_fn()

                expired_count = 0
                revoked_count = 0
                failed_count = 0
                auth_error_count = 0

                # 1. Inspect potentially stale running jobs that have live OS workers so we never kill healthy slow jobs
                skipped_live_jobs_count = 0
                with self.store.connect() as conn:
                    stale_candidates = conn.execute(
                        "SELECT id, owner_pid, worker_host, worker_start_time_ticks FROM background_jobs "
                        "WHERE status IN ('RUNNING', 'CANCEL_REQUESTED', 'RECOVERY_PENDING') AND lease_expires_at < ?",
                        (now,),
                    ).fetchall()
                for r in stale_candidates:
                    if self.store._is_pid_alive_on_host(
                        r["owner_pid"], r["worker_host"], r["worker_start_time_ticks"]
                    ):
                        skipped_live_jobs_count += 1

                # 2. Recover strictly dead/reused-PID abandoned jobs via fencing-token CAS + audit log
                recovered_jobs_count = self.store.recover_stale_jobs()

                # 3. Transition TTL-elapsed ACTIVE Vault leases
                with self.store.connect(immediate=True) as conn:
                    expired_rows = conn.execute(
                        "SELECT lease_id, db_username FROM vault_leases WHERE status = 'ACTIVE' AND expires_at <= ?",
                        (now,),
                    ).fetchall()
                    if expired_rows:
                        conn.execute(
                            "UPDATE vault_leases SET status = 'EXPIRED' WHERE status = 'ACTIVE' AND expires_at <= ?",
                            (now,),
                        )
                        expired_count = len(expired_rows)

                    pending_rows = conn.execute(
                        """
                        SELECT lease_id, db_username, revocation_attempts
                        FROM vault_leases
                        WHERE status = 'REVOCATION_PENDING' AND (next_retry_at IS NULL OR next_retry_at <= ?)
                        """,
                        (now,),
                    ).fetchall()

                for row in expired_rows:
                    self.store.record_audit_event(
                        None,
                        "system_reaper",
                        "System",
                        "vault",
                        "LEASE_EXPIRED",
                        "SUCCESS",
                        "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED",
                        resource_id=row["lease_id"],
                        details={"db_username": row["db_username"]},
                    )

                # 4. Retry REVOCATION_PENDING Vault leases with explicit auth vs transient error classification
                for row in pending_rows:
                    lid = row["lease_id"]
                    attempts = int(row["revocation_attempts"]) + 1
                    try:
                        if mode == "live":
                            self.revoke_http_fn(vault_addr, lid)
                        revoked_at = utc_now_iso()
                        with self.store.connect(immediate=True) as conn:
                            conn.execute(
                                "UPDATE vault_leases SET status = 'REVOKED', revoked_at = ?, last_revocation_error = NULL WHERE lease_id = ?",
                                (revoked_at, lid),
                            )
                        self.store.record_audit_event(
                            None,
                            "system_reaper",
                            "System",
                            "vault",
                            "VAULT_REVOKE_RETRY_OK",
                            "SUCCESS",
                            "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED",
                            resource_id=lid,
                            details={"attempts": attempts},
                        )
                        revoked_count += 1
                    except VaultAuthError as exc:
                        auth_error_count += 1
                        err_kind = "AUTH_ERROR"
                        err_msg = f"[{err_kind}] {str(exc)}"
                        logger.error(
                            "Vault revocation authorization error for lease=%s attempt=%d: %s",
                            lid,
                            attempts,
                            type(exc).__name__,
                        )
                        self._handle_revocation_failure(
                            lid=lid,
                            attempts=attempts,
                            now=now,
                            mode=mode,
                            err_kind=err_kind,
                            err_msg=err_msg,
                        )
                        if attempts >= self.MAX_REVOCATION_ATTEMPTS:
                            failed_count += 1
                    except (VaultTransientError, Exception) as exc:
                        err_kind = "TRANSIENT_HTTP"
                        err_msg = f"[{err_kind}] {str(exc)}"
                        logger.warning(
                            "Vault revocation transient failure for lease=%s attempt=%d: %s",
                            lid,
                            attempts,
                            str(exc),
                        )
                        self._handle_revocation_failure(
                            lid=lid,
                            attempts=attempts,
                            now=now,
                            mode=mode,
                            err_kind=err_kind,
                            err_msg=err_msg,
                        )
                        if attempts >= self.MAX_REVOCATION_ATTEMPTS:
                            failed_count += 1

                with self.store.connect() as conn:
                    rem_active = conn.execute(
                        "SELECT COUNT(*) AS c FROM vault_leases WHERE status = 'ACTIVE'"
                    ).fetchone()["c"]

                with self._health_lock:
                    self.last_success_at = utc_now_iso()
                    self.consecutive_failures = 0
                    self.last_error = None

                return {
                    "expired_count": expired_count,
                    "revoked_count": revoked_count,
                    "failed_count": failed_count,
                    "auth_error_count": auth_error_count,
                    "remaining_active_count": rem_active,
                    "recovered_jobs_count": recovered_jobs_count,
                    "skipped_live_jobs_count": skipped_live_jobs_count,
                }
            except Exception as exc:
                with self._health_lock:
                    self.consecutive_failures += 1
                    self.total_sweep_failures += 1
                    self.last_error = f"{type(exc).__name__}: {str(exc)[:200]}"
                logger.exception("LeaseReaperWorker sweep failed (consecutive=%d)", self.consecutive_failures)
                raise

    def _handle_revocation_failure(
        self,
        lid: str,
        attempts: int,
        now: float,
        mode: str,
        err_kind: str,
        err_msg: str,
    ) -> None:
        prov = "LIVE_MEASURED" if mode == "live" else "LOCAL_SIMULATED"
        if attempts >= self.MAX_REVOCATION_ATTEMPTS:
            with self.store.connect(immediate=True) as conn:
                conn.execute(
                    "UPDATE vault_leases SET status = 'REVOCATION_FAILED', revocation_attempts = ?, last_revocation_error = ? WHERE lease_id = ?",
                    (attempts, err_msg, lid),
                )
                existing_alert = conn.execute(
                    "SELECT id FROM monitoring_alerts WHERE cluster_id IS NULL AND alert_name = 'VaultRevocationFailed'"
                ).fetchone()
                if existing_alert:
                    conn.execute(
                        "UPDATE monitoring_alerts SET current_value = ?, source_state = 'FIRING', provenance = ?, fired_at = ?, resolved_at = NULL WHERE id = ?",
                        (str(attempts), prov, utc_now_iso(), existing_alert["id"]),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO monitoring_alerts (
                            id, cluster_id, alert_name, severity, metric_name, current_value, threshold,
                            source_state, ack_state, silence_state, provenance, fired_at
                        ) VALUES (?, NULL, 'VaultRevocationFailed', 'critical', 'vault_revocation_failed_count', ?, '> 0', 'FIRING', 'UNACKNOWLEDGED', 'NONE', ?, ?)
                        """,
                        (str(uuid.uuid4()), str(attempts), prov, utc_now_iso()),
                    )
            self.store.record_audit_event(
                None,
                "system_reaper",
                "System",
                "vault",
                "VAULT_REVOKE_ESCALATED",
                "FAILED",
                prov,
                resource_id=lid,
                details={"attempts": attempts, "classification": err_kind, "error": err_msg},
            )
        else:
            delay = self.BASE_BACKOFF_SECONDS * (2 ** (attempts - 1))
            with self.store.connect(immediate=True) as conn:
                conn.execute(
                    "UPDATE vault_leases SET revocation_attempts = ?, last_revocation_error = ?, next_retry_at = ? WHERE lease_id = ?",
                    (attempts, err_msg, now + delay, lid),
                )
            if err_kind == "AUTH_ERROR":
                self.store.record_audit_event(
                    None,
                    "system_reaper",
                    "System",
                    "vault",
                    "VAULT_REVOKE_AUTH_FAILED",
                    "FAILED",
                    prov,
                    resource_id=lid,
                    details={"attempts": attempts, "classification": err_kind, "error": err_msg},
                )

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(self.interval_seconds):
                try:
                    self.sweep_once()
                except Exception as exc:
                    # Logged in sweep_once(); loop continues safely for transient failures
                    logger.warning("Reaper daemon continuing after sweep exception: %s", type(exc).__name__)

        self._thread = threading.Thread(target=_loop, daemon=True, name="cf-lease-reaper")
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=timeout)
            if not self._thread.is_alive():
                self._thread = None
