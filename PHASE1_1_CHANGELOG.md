# CloudForge-IaC — Phase 1.1 Critical Hardening Changelog

## Summary
Phase 1.1 resolves reliability, concurrency, and authentication defects uncovered during critical hardening review while maintaining backward compatibility and avoiding any UI redesign.

---

## Fixes Applied

### 1. Subprocess Output Pipe Deadlock & Unbounded Memory (`src/services/job_service.py`)
- **Defect:** `run_monitored_subprocess()` previously passed `stdout=subprocess.PIPE, stderr=subprocess.PIPE` and only called `proc.communicate()` after `proc.poll()` exited, causing any child emitting `>64 KB` (OS pipe buffer limit) to deadlock until command timeout (reproduced locally: `print("X" * 262144)` timed out in `7.07s`).
- **Fix:** Replaced `PIPE` with unlinked private `tempfile.TemporaryFile(mode="w+b")` descriptors cleaned automatically on close, added `_read_bounded_stream()` (default `max_output_bytes=524_288` per stream with explicit truncation notice), and ensured `finally` always terminates orphaned PGIDs and reaps child processes.
- **Verification:** Re-ran reproduction (`0.03s`, `returncode=0`) and `test_subprocess_large_output_no_pipe_deadlock_and_bounded_memory` (`512 KB` stdout + `256 KB` stderr + truncation + timeout PGID cleanup).

### 2. Vault Reaper & Service Production Authentication (`src/utils/vault_client.py`, `src/utils/config.py`, `src/services/reaper_worker.py`, `src/services/platform_service.py`)
- **Defect:** `LeaseReaperWorker` and `CloudForgePlatformService.revoke_vault_lease()` previously assumed production Vault auth always used `VAULT_TOKEN`, and `ConfigService` rejected `ENVIRONMENT=production` when non-token auth was configured.
- **Fix:** Extracted shared `build_authenticated_vault_client()` and `revoke_lease_with_configured_auth()` in `src/utils/vault_client.py` supporting `token`, `token_file` (e.g., Helm Vault Agent `/home/vault/.token`), `kubernetes` ServiceAccount JWT (`auth/kubernetes`), `approle`, and `auto` selection. Explicitly separated `VaultAuthError` (`401`/`403`/missing credentials, tagged `[AUTH_ERROR]` + `VAULT_REVOKE_AUTH_FAILED` audit event) from `VaultTransientError` (`[TRANSIENT_HTTP]`) without ever logging secrets or tokens.
- **Verification:** `test_vault_reaper_auth_methods_and_classification`.

### 3. Reaper Observability & Transient Failure Resilience (`src/services/reaper_worker.py`, `src/services/platform_service.py`)
- **Defect:** Background reaper loop previously swallowed exceptions silently (`except Exception: pass`) and lacked failure counters or timestamps.
- **Fix:** Replaced silent catch with structured logging (`cloudforge.reaper`), tracked `last_sweep_at`, `last_success_at`, `consecutive_failures`, `total_sweeps`, `total_sweep_failures`, and `last_error` via `get_health()` (and `CloudForgePlatformService.get_reaper_health()`), and ensured transient sweep errors keep the worker alive for recovery on subsequent ticks while preserving graceful `stop()`.
- **Verification:** `test_reaper_observability_health_and_transient_resilience`.

### 4. Threaded Prometheus Metrics Exporter (`src/services/metrics_exporter.py`)
- **Defect:** `MetricsExporterServer` previously used single-threaded `wsgiref.simple_server.WSGIServer` and lacked duplicate-start or explicit port-conflict protection.
- **Fix:** Upgraded to `_ThreadedWSGIServer(ThreadingMixIn, WSGIServer)` (`daemon_threads=True`, `allow_reuse_address=True`), added process-wide endpoint tracking (`_active_bindings`), raised explicit `ValidationError` on duplicate `start()` and `ExternalIntegrationError` on port conflicts, and added `cloudforge_reaper_healthy` / `cloudforge_reaper_consecutive_failures`.
- **Verification:** `test_metrics_exporter_threaded_concurrent_scrapes_duplicate_and_port_conflict` (20 concurrent HTTP scrapes against live SQLite WAL).

### 5. Reproducible Environment & Smoke Test Separation
- Added `.python-version` (`3.12.3`), `requirements-lock.txt` (64 pinned packages via `uv pip freeze`), `pytest.ini` (`smoke` marker), and `tests/test_smoke_infrastructure.py` separating mocked unit/integration tests from real-infrastructure smoke checks.
