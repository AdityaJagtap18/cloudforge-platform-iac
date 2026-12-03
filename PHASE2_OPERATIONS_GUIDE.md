# CloudForge-IaC — Phase 2 Operations Guide

## 1. System Prerequisites (Clean Setup)
- **Python:** `3.12.3` (see [`.python-version`](file:///home/aditya/Desktop/cloudforge-platform-iac/.python-version))
- **Locked Python Dependencies:** [`requirements-lock.txt`](file:///home/aditya/Desktop/cloudforge-platform-iac/requirements-lock.txt)
- **Optional Live Infrastructure Binaries & Services:**
  - `terraform` (`>= 1.8`), `helm` (`>= 3.x`) on `PATH`
  - Valid `KUBECONFIG` pointing to an accessible Kubernetes API (`kind`, `k3d`, EKS, GKE)
  - HashiCorp Vault (`VAULT_ADDR`) reachable + configured auth (`VAULT_AUTH_METHOD`)
  - Prometheus (`PROMETHEUS_URL`) and Alertmanager (`ALERTMANAGER_URL`) HTTP endpoints

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements-lock.txt
cp .env.example .env
```

## 2. Configuration & Adapter Modes
Switch individual subsystems between `local_simulated` and `live` via **Settings → Adapter Modes & Probes** (requires `config:manage` permission / Platform Administrator) or configure `.env` using keys in [`.env.example`](file:///home/aditya/Desktop/cloudforge-platform-iac/.env.example):
- **Vault Auth (`VAULT_AUTH_METHOD`):** `auto` | `token` | `token_file` | `kubernetes` | `approle`
  - Kubernetes auth example (`production`): `ENVIRONMENT=production`, `VAULT_AUTH_METHOD=kubernetes`, `VAULT_K8S_ROLE=platform-app-role`, `GRAFANA_ADMIN_PASSWORD=<strong-password>`.
- **Prometheus & Alertmanager:** `PROMETHEUS_URL=http://localhost:9090`, `ALERTMANAGER_URL=http://localhost:9093`, `PROMETHEUS_EXPORTER_PORT=9101`.

## 3. Adapter Operations Overview
Every adapter exposes operations via [`IntegrationRegistry`](file:///home/aditya/Desktop/cloudforge-platform-iac/src/integrations/registry.py) and `CloudForgePlatformService.execute_adapter_operation(...)`:
- **Terraform:** `validate` → `init` → `plan` → review sanitized diff (`show_plan`) → approved `apply` (`confirm=True`) → `drift_detect` / `state_show`.
- **Kubernetes:** `cluster_info`, `list_nodes`, `list_pods`, `list_deployments`, `scale_deployment`, `restart_deployment`, `rollout_status`, `pod_logs`, `cordon_node`, PDB-checked `drain_node`, `uncordon_node`.
- **Helm:** `chart_inspect`, `rendered_manifests`, `install` / `upgrade` (supports `dry_run=True`), `rollback`, `uninstall`, `status`, `history`.
- **Vault:** `health`, `auth_status`, `list_engines`, `kv_read`, `kv_write`, `lease_lookup`, `lease_renew`, `lease_revoke`, `transit_health`.
- **Prometheus & Alertmanager:** `instant_query`, `range_query`, `targets`, `rules`, `alerts`, `create_silence`, `delete_silence`, `acknowledge_alert`, `list_receivers`.

## 4. Testing Commands (Levels 1–3)

```bash
# Level 1 & Level 2: Unit tests + Mock integration + SQLite + UI AppTest (57 tests)
.venv/bin/pytest -m "not smoke" -v

# Level 3: Opt-in read-only live infrastructure smoke tests (requires live CLIs/services)
CLOUDFORGE_RUN_LIVE_SMOKE=1 .venv/bin/pytest -m smoke -v
```

## 5. Known Limitations
1. Workstations without `terraform`, `helm`, or running clusters cannot execute `LIVE` operations; adapters report `UNAVAILABLE` (`NOT_INSTALLED`) when switched to `live` mode or `SIMULATED` when kept in `local_simulated`.
2. Terraform, Helm, Vault, Prometheus, and Alertmanager live protocol flows were verified via comprehensive mocks (`tests/test_phase2_adapters_infra.py`, `tests/test_phase2_adapters_sec_obs.py`); live multi-service cluster testing should be executed with `CLOUDFORGE_RUN_LIVE_SMOKE=1` in your target staging/kind environment.
