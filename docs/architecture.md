# Architecture Specification: CloudForge-IaC (PRJ-08)

## 1. System Overview
CloudForge-IaC is an enterprise-grade cloud platform control plane orchestrating **Terraform**, **Kubernetes**, **Helm**, **HashiCorp Vault**, and **Prometheus & Grafana** on top of a transactional **SQLite WAL** persistence boundary and RBAC-enforced **Streamlit** UI.

In **Phase 1**, the platform runtime was decomposed out of monolithic scripts into explicit backend services:
- **`ConfigService` (`src/utils/config.py`)**: Typed configuration snapshot (`CloudForgeSettings`), `.env` loading via `python-dotenv`, startup production secret/TTL validation, structured logging (`configure_logging`), and secret masking (`mask_value`).
- **`CloudForgeStore` (`src/services/persistence.py`)**: 21 application tables + `schema_migrations`, `transit_kek_rotations`, and `integration_health_cache` (migrations `v2.1.0` -> `v2.1.1` -> `v2.1.2`), hash-chained append-only `audit_events`, external `.transit_kek` AES-256-GCM envelope key wrapping + resumable KEK rotation, and fencing/PID-reuse-safe crash recovery.
- **`JobService` (`src/services/job_service.py`)**: `ThreadPoolExecutor` async job execution, monotonic `fencing_token` atomic claims, `worker_start_time_ticks` (`/proc/<pid>/stat` PID-reuse guard), isolated PGID subprocess execution (`start_new_session=True`), `SIGTERM` -> 5s -> `SIGKILL` cancellation, retries with `parent_job_id`, and durable TF/Chaos crash compensation.
- **`LeaseReaperWorker` (`src/services/reaper_worker.py`)**: Independent 15s background daemon sweeping expired Vault leases (`ACTIVE -> EXPIRED`), retrying `REVOCATION_PENDING` with exponential backoff (`MAX_REVOCATION_ATTEMPTS = 10` -> `REVOCATION_FAILED` + critical alert), and safely recovering abandoned dead-worker jobs without terminating healthy slow workers.
- **`MetricsExporterServer` (`src/services/metrics_exporter.py`)**: Guarded WSGI `/metrics` exporter (default `:9101`) using an isolated `CollectorRegistry` and live SQLite WAL queries (`CloudForgeSQLiteCollector`), emitting ADR-010 platform metrics and Phase 1 job, worker heartbeat, integration availability, and app health metrics.

```mermaid
flowchart TD
    UI[Streamlit Control Plane<br/>app/streamlit_app.py] -->|session_token| Facade[CloudForgePlatformService<br/>src/services/platform_service.py]
    Facade --> Auth[AuthService & UserAdminService<br/>src/services/auth_service.py]
    Facade --> Cfg[ConfigService<br/>src/utils/config.py]
    Facade --> Jobs[JobService<br/>src/services/job_service.py]
    Facade --> Store[CloudForgeStore SQLite WAL<br/>src/services/persistence.py]
    Reaper[LeaseReaperWorker 15s<br/>src/services/reaper_worker.py] --> Store
    Jobs --> Store
    Exporter[MetricsExporterServer :9101/metrics<br/>src/services/metrics_exporter.py] --> Store
    Facade --> Probes[Genuine Integration Probes<br/>TF/Helm CLI, K8s SDK, hvac, HTTP]
```

## 2. Database Schema & Ordered Migrations (`CloudForgeStore`)

| Migration Version | Description | Objects / Columns Added |
|---|---|---|
| `v2.1.0` | Baseline 21-table schema & immutable triggers | `schema_migrations`, RBAC tables, `terraform_*`, `kubernetes_clusters`, `helm_releases`, `vault_*`, `monitoring_alerts`, `metric_samples`, `background_jobs`, `operation_locks`, `chaos_experiments`, append-only `audit_events` |
| `v2.1.1` | Job fencing, durations, PID-reuse guard & KEK rotation journal | `background_jobs.(fencing_token, queued_at, started_at, retry_count, recovery_attempts, worker_start_time_ticks)`, `operation_locks.(fencing_token, worker_start_time_ticks)`, table `transit_kek_rotations` |
| `v2.1.2` | Reaper/job indexes & integration health snapshot cache | Table `integration_health_cache`, indexes `idx_jobs_status_lease`, `idx_leases_status_exp` |

## 3. Core Technological Components

| Component | Assigned Technology | Role & Current Mode |
|---|---|---|
| **IaC Orchestration** | Terraform | Local HCL parser & stateful plan/apply/drift engine (`terraform_engine.py`); `live` binary probe via `terraform version -json`. |
| **Container Platform** | Kubernetes + Helm | Local Helm YAML merge/template renderer & `kubernetes` Python SDK (`CoreV1Api`) health probe / `AutoscalingV2Api` live HPA hook. |
| **Secrets Engine** | HashiCorp Vault | Local AES-256-GCM Transit DEK/KEK encryption + dynamic lease lifecycle + `hvac` `/v1/sys/health` probe + live HTTP `/v1/sys/leases/revoke` with `REVOCATION_PENDING` reaper retries. |
| **Observability** | Prometheus + Grafana | Real WSGI `/metrics` HTTP server (`:9101`), aligned `alert_rules.yml` & Helm `prometheus-rules.yaml`, HTTP `/api/health` & `/-/healthy` checks. |
| **Reliability & Jobs** | `JobService` + `LeaseReaperWorker` | Atomic lock + fencing tokens, PGID subprocess termination, `/proc` starttime PID-reuse guard, durable TF/Chaos crash compensation. |
| **Presentation** | Streamlit | Preserved enterprise UI wired to `ConfigService`, `JobService` Cancel/Retry, `get_hpa_status`, `/metrics` exporter control, and Grafana/alert rule panels. |
