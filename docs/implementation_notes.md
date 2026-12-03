# Implementation Notes: CloudForge-IaC (PRJ-08)

## 1. Local Simulation vs. Live Infrastructure Boundaries

| Subsystem | Local Development (`local_simulated`) | Live Mode (`live`) |
|---|---|---|
| **Configuration (`ConfigService`)** | Loads `.env` & env vars; defaults permitted in `local`/`staging` with warnings. | Requires non-root Vault auth (`VAULT_TOKEN`, `VAULT_TOKEN_FILE`, `approle`, or `kubernetes` `VAULT_K8S_ROLE`) and non-default `GRAFANA_ADMIN_PASSWORD` in `production`. |
| **Terraform / Helm** | Local HCL parser & Helm YAML template renderer (`terraform_engine.py`, `k8s_helm_manager.py`). | Probes real CLI binaries (`terraform version -json`, `helm version --short`); full `apply`/`destroy`/`upgrade` CLI streaming remains Phase 3+. |
| **Kubernetes API** | SQLite `kubernetes_clusters` & `helm_releases` state mirror (`SIMULATED` when unreachable). | Validates `KUBECONFIG` YAML (`MISCONFIGURED` if invalid) and probes `CoreV1Api().get_api_resources()` / `AutoscalingV2Api` when `mode=live`. |
| **HashiCorp Vault** | Local AES-256-GCM Transit (`vault:vN:...`) wrapped by `.transit_kek` (`0600`) and SQLite lease engine. | Uses shared `hvac` auth (`token`, `token_file`, `kubernetes`, `approle`) for health & lease revocation with `REVOCATION_PENDING` reaper backoff retries. |
| **Prometheus & Grafana** | Native SQLite WAL metrics (`MetricsExporterServer` at `:9101/metrics`) + `metric_samples` Grafana panel replay. | HTTP probes to `PROMETHEUS_URL/-/healthy` & `GRAFANA_URL/api/health`; live PromQL `query_range` remains Phase 6+. |

## 2. Database Migration & Recovery Procedures

### Safe Upgrade Procedure
1. `CloudForgeStore.initialize()` runs ordered idempotent migrations (`v2.1.0` -> `v2.1.1` -> `v2.1.2`) automatically on startup using `CREATE TABLE IF NOT EXISTS` and `PRAGMA table_info(...)` additive `ALTER TABLE` guards.
2. Existing rows in all tables are preserved and `_validate_schema_compatibility(conn)` verifies required tables and Phase 1 columns before startup proceeds.
3. Operators with `system:maintain` permission can inspect migration state via `Settings -> Database Maintenance` (`service.get_migration_status`) and take an online consistent SQLite backup (`service.run_db_maintenance`) which excludes binary `.tfplan` artifacts and `.transit_kek`.

### Rollback & Interrupted Operation Recovery
- **Interrupted Database Maintenance / Upgrade:** Because migrations `v2.1.1` and `v2.1.2` are strictly additive, restore the pre-upgrade `.backup.db` snapshot from `data/backups/` before downgrading code if ever needed.
- **Interrupted KEK Rotation:** `CloudForgeStore.rotate_transit_kek(new_kek_b64, old_kek_b64=...)` logs progress in `transit_kek_rotations`. If interrupted mid-rotation, re-invoking `rotate_transit_kek` with the same `new_kek_b64` and `old_kek_b64` skips already-rotated DEKs (verifying decryption), re-wraps remaining legacy DEKs, and atomically finalizes `.transit_kek` (`0600`).
- **Interrupted Background Jobs:** On startup and reaper sweep, `recover_stale_jobs()` checks both `lease_expires_at < now` and host PID liveness + `/proc/<pid>/stat` start ticks. Only confirmed dead/PID-reused jobs are marked `INTERRUPTED` (via `fencing_token` CAS), locks are released, Terraform state sets `needs_reconciliation = 1`, and Chaos experiments revert uncleaned node mutations (`INTERRUPTED_RECOVERED`).

## 3. Clean Environment Setup & Reproducible Verification

- **Supported Python Version:** Python `3.12` (tested on `3.12.3`, recorded in [`.python-version`](file:///home/aditya/Desktop/cloudforge-platform-iac/.python-version)).
- **Pinned Lockfile:** [`requirements-lock.txt`](file:///home/aditya/Desktop/cloudforge-platform-iac/requirements-lock.txt) (64 pinned packages).

```bash
# 1. Clean virtualenv setup using locked dependencies
python3.12 -m venv .venv
.venv/bin/pip install -r requirements-lock.txt

# 2. Configure local env template (optional for ENVIRONMENT=local)
cp .env.example .env

# 3. Run unit & mocked/SQLite integration suite (excludes live cluster smoke tests)
.venv/bin/pytest -m "not smoke" -v

# 4. Run live infrastructure smoke tests on a provisioned host
CLOUDFORGE_RUN_LIVE_SMOKE=1 .venv/bin/pytest -m smoke -v

# 5. Launch the Streamlit control plane
.venv/bin/streamlit run app/streamlit_app.py --server.port 8501 --server.headless true

# 6. (Optional) Launch standalone threaded Prometheus /metrics exporter on :9101
.venv/bin/python -m src.services.metrics_exporter
```
