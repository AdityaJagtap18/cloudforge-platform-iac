# CloudForge-IaC — Phase 2 Security Review

## 1. Execution & Subprocess Security
- **Zero `shell=True` Invocations:** Both [`TerraformCLIExecutor`](file:///home/aditya/Desktop/cloudforge-platform-iac/src/integrations/terraform/executor.py) and [`HelmCLIExecutor`](file:///home/aditya/Desktop/cloudforge-platform-iac/src/integrations/helm/executor.py) execute external binaries exclusively via `subprocess.Popen` / `JobService.run_monitored_subprocess` with explicit argument lists.
- **Input & Identifier Sanitization:** Workspace names (`^[a-zA-Z0-9_-]{1,32}$`), Kubernetes names (`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`), Helm release names/namespaces, Vault KV-v2 paths (`..` rejected), and Helm repository URLs (`https://`, `http://`, `oci://`) are validated before command/API construction.
- **Process-Group & Output Bounds:** `JobService.run_monitored_subprocess` uses `start_new_session=True` + PGID termination (`SIGTERM` -> `SIGKILL`) and private unlinked temporary files bounded by `max_output_bytes`.

## 2. Secrets, Artifact Isolation & Audit Privacy
- **Terraform State & Plan Protection:**
  - `.tfplan` artifacts are saved inside `data/tf_plans/` (`0o700` directory, `0o600` files) outside source control, verified by SHA-256 digest before `apply`, and pruned after `900s` TTL.
  - `sanitize_terraform_state_payload()` and `scrub_secrets()` redact sensitive outputs (`password`, `token`, `secret`, `private_key`, `sensitive=True`) in `state_show` and `apply`.
  - Unprivileged roles (e.g., `Monitoring Observer`) are denied `terraform:read` on `state_show` and `show_plan`.
- **HashiCorp Vault Secret Handling:**
  - Production authentication reuses `Token`, `TokenFile`, `Kubernetes` JWT, and `AppRole` cleanly via [`src/utils/vault_client.py`](file:///home/aditya/Desktop/cloudforge-platform-iac/src/utils/vault_client.py).
  - `VaultAdapter` strips raw token IDs (`redact_token_metadata`) and excludes KV secret payloads from `audit_events`, logs, and exception strings (`test_vault_adapter_k8s_auth_kv_zero_secret_audit_and_sealed_handling`).

## 3. Operational Blast-Radius Controls
- **Two-Stage Plan Approval & Confirmation:** `TerraformAdapter` enforces explicit `confirm=True`, valid `'PLANNED'` status, matching `base_serial`, plan SHA-256 verification for `apply`, and exact environment-name typing + `terraform:destroy` permission for `destroy`. Non-idempotent destructive jobs set `auto_retry_safe=False`.
- **Kubernetes PDB & System Workload Protection:**
  - `delete_pod` rejects control-plane/system namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `vault-system`) and critical prefixes (`coredns`, `etcd`, `kube-apiserver`, `kube-scheduler`, `kube-controller-manager`) regardless of role.
  - `drain_node` inspects `PolicyV1Api` PodDisruptionBudgets BEFORE mutating node state and aborts (`PreconditionError`) if `disruptions_allowed < 1`; mid-drain eviction errors attempt automatic `uncordon` compensation.
- **Helm Context Scoping:** Every live Helm mutation passes `--kubeconfig` and `--kube-context`, failing with `PreconditionError` if active context mismatches expected target context.
- **Alert State Separation:** `AlertmanagerAdapter` keeps `source_state` strictly independent of `ack_state` and `silence_state`; silences/acknowledgements cannot falsely mark `FIRING` alerts as `RESOLVED`.
