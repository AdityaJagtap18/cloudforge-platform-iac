"""
Crash-recoverable background job coordinator, heartbeat manager, fencing-token worker,
PGID-safe subprocess cancellation, and retry service for CloudForge-IaC.
"""

from concurrent.futures import Future, ThreadPoolExecutor
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any, BinaryIO, Callable, Dict, List, Optional

from src.services.auth_service import ActorContext
from src.services.persistence import CloudForgeStore, scrub_secrets
from src.utils.errors import NotFoundError, ValidationError
from src.utils.provenance import utc_now_iso


VALID_JOB_STATES = {
    "PENDING",
    "RUNNING",
    "SUCCEEDED",
    "FAILED",
    "CANCEL_REQUESTED",
    "CANCELLED",
    "RETRY_PENDING",
    "RECOVERY_PENDING",
    "INTERRUPTED",
}


class JobService:
    """Manages locked sync/async jobs, fencing tokens, PID heartbeats, PGID cancellation, and retries."""

    HEARTBEAT_INTERVAL_S = 5.0
    LEASE_TTL_S = 30.0

    def __init__(
        self,
        store: CloudForgeStore,
        max_workers: int = 4,
        heartbeat_interval_s: float = 5.0,
        lease_ttl_s: float = 30.0,
    ):
        self.store = store
        self.HEARTBEAT_INTERVAL_S = float(heartbeat_interval_s)
        self.LEASE_TTL_S = float(lease_ttl_s)
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="cf-job")
        self._futures: Dict[str, Future] = {}
        self._handlers: Dict[str, Callable[..., Any]] = {}
        self._lock = threading.Lock()
        self._shutdown = False

    def register_handler(self, job_type: str, fn: Callable[..., Any]) -> None:
        self._handlers[job_type] = fn

    def create_job(
        self,
        actor: ActorContext,
        job_type: str,
        lock_key: Optional[str],
        idempotency_key: Optional[str] = None,
        snapshot: Optional[Dict[str, Any]] = None,
        parent_job_id: Optional[str] = None,
        initial_status: str = "RUNNING",
        retry_count: int = 0,
    ) -> str:
        if initial_status not in {"PENDING", "RUNNING", "RETRY_PENDING"}:
            raise ValidationError(f"Unsupported initial job status '{initial_status}'.")
        job_id = str(uuid.uuid4())
        idem = idempotency_key or f"{job_type}:{uuid.uuid4()}"
        now = time.time()
        start_ticks = self.store.get_process_start_ticks(os.getpid())
        with self.store.connect(immediate=True) as conn:
            existing = conn.execute("SELECT id, status FROM background_jobs WHERE idempotency_key = ?", (idem,)).fetchone()
            if existing:
                raise ValidationError(f"Duplicate idempotency_key '{idem}' (job {existing['id'][:8]}).")
            conn.execute(
                """
                INSERT INTO background_jobs (
                    id, job_type, idempotency_key, resource_lock_key, status, progress_pct,
                    cancel_requested, parent_job_id, pre_operation_snapshot_json, worker_id, worker_host,
                    owner_pid, worker_start_time_ticks, fencing_token, queued_at, started_at, retry_count,
                    heartbeat_at, lease_expires_at, initiated_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    job_type,
                    idem,
                    lock_key,
                    initial_status,
                    10 if initial_status == "RUNNING" else 0,
                    parent_job_id,
                    json.dumps(snapshot or {}),
                    self.store.worker_id,
                    self.store.worker_host,
                    os.getpid(),
                    start_ticks,
                    now,
                    now if initial_status == "RUNNING" else None,
                    int(retry_count),
                    now,
                    now + self.LEASE_TTL_S,
                    actor.user_id,
                    utc_now_iso(),
                ),
            )
        if lock_key:
            try:
                self.store.acquire_lock(lock_key, job_id, actor.user_id)
            except Exception:
                # Roll back dangling PENDING/RUNNING row if lock could not be acquired
                with self.store.connect(immediate=True) as conn:
                    conn.execute("DELETE FROM background_jobs WHERE id = ?", (job_id,))
                raise
        return job_id

    def claim_job(self, job_id: str) -> Optional[int]:
        """Atomically transition PENDING/RETRY_PENDING/RECOVERY_PENDING -> RUNNING with fencing token."""
        now = time.time()
        start_ticks = self.store.get_process_start_ticks(os.getpid())
        with self.store.connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT fencing_token FROM background_jobs WHERE id = ? AND status IN ('PENDING', 'RETRY_PENDING', 'RECOVERY_PENDING')",
                (job_id,),
            ).fetchone()
            if not row:
                return None
            next_token = int(row["fencing_token"] or 1) + 1
            cur = conn.execute(
                """
                UPDATE background_jobs
                SET status = 'RUNNING',
                    progress_pct = 10,
                    fencing_token = ?,
                    worker_id = ?,
                    worker_host = ?,
                    owner_pid = ?,
                    worker_start_time_ticks = ?,
                    started_at = COALESCE(started_at, ?),
                    heartbeat_at = ?,
                    lease_expires_at = ?
                WHERE id = ? AND status IN ('PENDING', 'RETRY_PENDING', 'RECOVERY_PENDING') AND fencing_token = ?
                """,
                (
                    next_token,
                    self.store.worker_id,
                    self.store.worker_host,
                    os.getpid(),
                    start_ticks,
                    now,
                    now,
                    now + self.LEASE_TTL_S,
                    job_id,
                    int(row["fencing_token"] or 1),
                ),
            )
            return next_token if cur.rowcount == 1 else None

    def update_heartbeat(
        self,
        job_id: str,
        lock_key: Optional[str] = None,
        progress_pct: Optional[int] = None,
        fencing_token: Optional[int] = None,
    ) -> bool:
        """Extend heartbeat & lease; returns True if cancellation was requested."""
        now = time.time()
        with self.store.connect(immediate=True) as conn:
            where_fence = " AND fencing_token = ?" if fencing_token is not None else ""
            params: List[Any] = [now, now + self.LEASE_TTL_S]
            set_prog = ""
            if progress_pct is not None:
                set_prog = ", progress_pct = ?"
                params.append(int(progress_pct))
            params.append(job_id)
            if fencing_token is not None:
                params.append(int(fencing_token))

            conn.execute(
                f"UPDATE background_jobs SET heartbeat_at = ?, lease_expires_at = ?{set_prog} "
                f"WHERE id = ? AND status IN ('RUNNING', 'CANCEL_REQUESTED'){where_fence}",
                params,
            )
            if lock_key:
                conn.execute(
                    "UPDATE operation_locks SET heartbeat_at = ?, expires_at = ? WHERE lock_key = ? AND job_id = ?",
                    (now, now + 600, lock_key, job_id),
                )
            row = conn.execute("SELECT cancel_requested, status FROM background_jobs WHERE id = ?", (job_id,)).fetchone()
        return bool(row and (row["cancel_requested"] or row["status"] == "CANCEL_REQUESTED"))

    @staticmethod
    def _read_bounded_stream(fh: BinaryIO, max_bytes: int) -> str:
        """Read up to max_bytes from a binary stream without unbounded memory growth."""
        fh.flush()
        total_bytes = os.fstat(fh.fileno()).st_size
        fh.seek(0)
        data = fh.read(max(0, int(max_bytes)))
        text = data.decode("utf-8", errors="replace")
        if total_bytes > max_bytes:
            text += f"\n... [truncated {total_bytes - max_bytes} bytes; captured {max_bytes}/{total_bytes} bytes] ..."
        return text

    def run_monitored_subprocess(
        self,
        job_id: str,
        cmd: List[str],
        cwd: str,
        env: Optional[Dict[str, str]] = None,
        timeout_seconds: int = 300,
        max_output_bytes: int = 524_288,
    ) -> subprocess.CompletedProcess:
        """
        Execute subprocess in isolated PGID (start_new_session=True) using temporary output files
        to avoid OS PIPE buffer deadlocks while enforcing bounded memory capture and heartbeat polling.
        """
        with tempfile.TemporaryFile(mode="w+b") as stdout_f, tempfile.TemporaryFile(mode="w+b") as stderr_f:
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=env,
                stdout=stdout_f,
                stderr=stderr_f,
                shell=False,
                start_new_session=True,
            )
            pgid = os.getpgid(proc.pid)
            with self.store.connect(immediate=True) as conn:
                conn.execute("UPDATE background_jobs SET child_pgid = ? WHERE id = ?", (pgid, job_id))

            start = time.time()
            try:
                while proc.poll() is None:
                    if self.update_heartbeat(job_id):
                        self._terminate_pgid(pgid)
                        proc.wait(timeout=5)
                        raise ValidationError(f"Job '{job_id[:8]}' cancelled by operator.")
                    if time.time() - start > timeout_seconds:
                        self._terminate_pgid(pgid)
                        proc.wait(timeout=5)
                        raise TimeoutError(f"Command timed out after {timeout_seconds}s.")
                    time.sleep(0.15)
                proc.wait()
            finally:
                if proc.poll() is None:
                    self._terminate_pgid(pgid)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()

            stdout = self._read_bounded_stream(stdout_f, max_output_bytes)
            stderr = self._read_bounded_stream(stderr_f, max_output_bytes)

        with self.store.connect() as conn:
            row = conn.execute("SELECT cancel_requested, status FROM background_jobs WHERE id = ?", (job_id,)).fetchone()
        if row and (row["cancel_requested"] or row["status"] == "CANCEL_REQUESTED"):
            raise ValidationError(f"Job '{job_id[:8]}' cancelled by operator.")
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)

    @staticmethod
    def _terminate_pgid(pgid: int) -> None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            return
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                os.killpg(pgid, 0)
                time.sleep(0.1)
            except ProcessLookupError:
                return
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def finish_job(
        self,
        job_id: str,
        lock_key: Optional[str],
        status: str,
        result: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> None:
        if status not in VALID_JOB_STATES:
            raise ValidationError(f"Invalid terminal job status '{status}'.")
        try:
            with self.store.connect(immediate=True) as conn:
                if fencing_token is not None:
                    conn.execute(
                        """
                        UPDATE background_jobs
                        SET status = ?, progress_pct = ?, result_json = ?, error_message = ?, finished_at = ?, child_pgid = NULL
                        WHERE id = ? AND fencing_token = ?
                        """,
                        (
                            status,
                            100 if status == "SUCCEEDED" else 0,
                            json.dumps(scrub_secrets(result or {})),
                            error,
                            utc_now_iso(),
                            job_id,
                            int(fencing_token),
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE background_jobs
                        SET status = ?, progress_pct = ?, result_json = ?, error_message = ?, finished_at = ?, child_pgid = NULL
                        WHERE id = ?
                        """,
                        (
                            status,
                            100 if status == "SUCCEEDED" else 0,
                            json.dumps(scrub_secrets(result or {})),
                            error,
                            utc_now_iso(),
                            job_id,
                        ),
                    )
        finally:
            if lock_key:
                self.store.release_lock(lock_key, job_id)

    def submit_async_job(
        self,
        actor: ActorContext,
        job_type: str,
        lock_key: Optional[str],
        fn: Callable[[str], Dict[str, Any]],
        idempotency_key: Optional[str] = None,
        snapshot: Optional[Dict[str, Any]] = None,
        parent_job_id: Optional[str] = None,
        retry_count: int = 0,
    ) -> str:
        job_id = self.create_job(
            actor,
            job_type,
            lock_key,
            idempotency_key=idempotency_key,
            snapshot=snapshot,
            parent_job_id=parent_job_id,
            initial_status="PENDING",
            retry_count=retry_count,
        )

        def _runner() -> None:
            token = self.claim_job(job_id)
            if token is None:
                return
            stop_hb = threading.Event()

            def _hb_loop() -> None:
                while not stop_hb.wait(self.HEARTBEAT_INTERVAL_S):
                    try:
                        self.update_heartbeat(job_id, lock_key=lock_key, fencing_token=token)
                    except Exception:
                        break

            hb_thread = threading.Thread(target=_hb_loop, daemon=True)
            hb_thread.start()
            try:
                res = fn(job_id)
                self.finish_job(job_id, lock_key, "SUCCEEDED", result=res, fencing_token=token)
            except ValidationError as exc:
                status = "CANCELLED" if "cancelled" in str(exc).lower() else "FAILED"
                self.finish_job(job_id, lock_key, status, error=str(exc), fencing_token=token)
            except Exception as exc:
                self.finish_job(job_id, lock_key, "FAILED", error=str(exc), fencing_token=token)
            finally:
                stop_hb.set()
                hb_thread.join(timeout=1.0)

        fut = self._executor.submit(_runner)
        with self._lock:
            self._futures[job_id] = fut
        return job_id

    def get_job(self, job_id: str) -> Dict[str, Any]:
        with self.store.connect() as conn:
            row = conn.execute("SELECT * FROM background_jobs WHERE id = ?", (job_id,)).fetchone()
        if not row:
            raise NotFoundError(f"Job '{job_id}' not found.")
        return dict(row)

    def wait_for_job(self, job_id: str, timeout: float = 10.0) -> Dict[str, Any]:
        with self._lock:
            fut = self._futures.get(job_id)
        if fut:
            fut.result(timeout=timeout)
        return self.get_job(job_id)

    def cancel_job(self, actor: ActorContext, job_id: str) -> Dict[str, Any]:
        pgid: Optional[int] = None
        transitioned_direct = False
        with self.store.connect(immediate=True) as conn:
            row = conn.execute("SELECT * FROM background_jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                raise NotFoundError(f"Job '{job_id}' not found.")
            if row["status"] not in {"PENDING", "RUNNING", "CANCEL_REQUESTED", "RETRY_PENDING"}:
                raise ValidationError(f"Cannot cancel job '{job_id[:8]}' in status '{row['status']}'.")
            if row["status"] in {"PENDING", "RETRY_PENDING"}:
                conn.execute(
                    "UPDATE background_jobs SET status = 'CANCELLED', cancel_requested = 1, error_message = ?, finished_at = ? WHERE id = ?",
                    ("Cancelled before worker start.", utc_now_iso(), job_id),
                )
                if row["resource_lock_key"]:
                    conn.execute("DELETE FROM operation_locks WHERE lock_key = ? AND job_id = ?", (row["resource_lock_key"], job_id))
                transitioned_direct = True
            else:
                conn.execute(
                    "UPDATE background_jobs SET status = 'CANCEL_REQUESTED', cancel_requested = 1 WHERE id = ? AND status = 'RUNNING'",
                    (job_id,),
                )
                pgid = row["child_pgid"]

        if pgid:
            self._terminate_pgid(int(pgid))
        self.store.record_audit_event(
            actor.user_id,
            actor.username,
            actor.role_name,
            "jobs",
            "CANCEL_JOB",
            "SUCCESS",
            "LOCAL_SIMULATED",
            resource_id=job_id,
            details={"direct_cancel": transitioned_direct, "pgid_signaled": bool(pgid)},
        )
        return {"job_id": job_id, "cancel_requested": True, "status": "CANCELLED" if transitioned_direct else "CANCEL_REQUESTED"}

    def retry_job(self, actor: ActorContext, job_id: str) -> Dict[str, Any]:
        with self.store.connect() as conn:
            row = conn.execute("SELECT * FROM background_jobs WHERE id = ?", (job_id,)).fetchone()
        if not row:
            raise NotFoundError(f"Job '{job_id}' not found.")
        if row["status"] not in {"FAILED", "INTERRUPTED"}:
            raise ValidationError(f"Only FAILED or INTERRUPTED jobs may be retried (status is '{row['status']}').")
        handler = self._handlers.get(row["job_type"])
        if not handler:
            raise ValidationError(f"No registered retry handler for job_type '{row['job_type']}'.")
        snapshot = json.loads(row["pre_operation_snapshot_json"] or "{}")
        next_retry_count = int(row["retry_count"] or 0) + 1
        new_job_id = self.submit_async_job(
            actor,
            row["job_type"],
            row["resource_lock_key"],
            lambda jid: handler(actor, snapshot, jid),
            snapshot=snapshot,
            parent_job_id=job_id,
            retry_count=next_retry_count,
        )
        self.store.record_audit_event(
            actor.user_id,
            actor.username,
            actor.role_name,
            "jobs",
            "RETRY_JOB",
            "SUCCESS",
            "LOCAL_SIMULATED",
            resource_id=new_job_id,
            details={"parent_job_id": job_id, "retry_count": next_retry_count},
        )
        return {"parent_job_id": job_id, "new_job_id": new_job_id, "status": "PENDING", "retry_count": next_retry_count}

    def recover_abandoned_jobs(self) -> int:
        return self.store.recover_stale_jobs()

    def shutdown(self, wait: bool = True) -> None:
        self._shutdown = True
        self._executor.shutdown(wait=wait)
