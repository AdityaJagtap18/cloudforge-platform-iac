import json
import os
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.integrations.base import AdapterHealthStatus, OperationRequest
from src.integrations.helm import HelmAdapter
from src.integrations.kubernetes import KubernetesAdapter
from src.integrations.registry import IntegrationRegistry
from src.integrations.terraform import TerraformAdapter
from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import AuthorizationError, PreconditionError, ValidationError


def _setup(tmp_path):
    svc = CloudForgePlatformService(
        environment="local",
        db_path=str(tmp_path / "cloudforge.db"),
        data_dir=str(tmp_path / "data"),
    )
    admin_tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]
    dev_tok = svc.auth.login("developer", "CloudForgeDev#2026")["session_token"]
    obs_tok = svc.auth.login("observer", "CloudForgeObs#2026")["session_token"]
    return (
        svc,
        svc.auth.resolve_actor(admin_tok),
        svc.auth.resolve_actor(dev_tok),
        svc.auth.resolve_actor(obs_tok),
    )


def test_terraform_adapter_live_mocked_and_safety_workflow(tmp_path, monkeypatch):
    svc, admin, dev, obs = _setup(tmp_path)
    mode = {"v": "local_simulated"}
    tf = TerraformAdapter(svc.store, svc.job_service, mode_fn=lambda: mode["v"])

    reg = IntegrationRegistry(svc.store)
    reg.register(tf)

    # 1. Registry health in simulated mode -> SIMULATED
    hr_sim = reg.health_report()
    assert hr_sim["probes"]["terraform"]["adapter_status"] == "SIMULATED"

    # 2. Switch to live mode without binary -> UNAVAILABLE + NOT_INSTALLED
    mode["v"] = "live"
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert tf.health_check().status == AdapterHealthStatus.UNAVAILABLE

    # 3. Mock live terraform binary & verify init -> plan -> approval check -> apply -> state_show redaction
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/terraform")

    def _fake_subprocess_run(cmd, **kw):
        if "version" in cmd:
            return SimpleNamespace(returncode=0, stdout='{"terraform_version": "1.8.5"}', stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def _fake_monitored(job_id, cmd, cwd, env=None, timeout_seconds=300):
        # Write realistic binary plan output when `-out=...` passed
        for a in cmd:
            if a.startswith("-out="):
                out_p = a.split("=", 1)[1]
                with open(out_p, "wb") as f:
                    f.write(b"fake-tfplan-binary")
        return subprocess.CompletedProcess(cmd, 0, "Plan executed cleanly", "")

    def _fake_run_cli(args, workspace, job_id=None, timeout_seconds=300):
        if job_id:
            cp = _fake_monitored(job_id, ["terraform"] + args, str(tmp_path))
            return SimpleNamespace(returncode=cp.returncode, stdout=cp.stdout, stderr=cp.stderr, duration_seconds=0.1, command=cp.args, timed_out=False)
        if args[:2] == ["show", "-json"] and len(args) == 3:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "resource_changes": [{"address": "kubernetes_namespace.env", "type": "kubernetes_namespace", "change": {"actions": ["create"]}}]
                }),
                stderr="",
                duration_seconds=0.05,
                command=args,
                timed_out=False,
            )
        if args[:2] == ["show", "-json"]:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "values": {
                        "root_module": {"resources": [{"address": "kubernetes_namespace.env", "type": "kubernetes_namespace"}]},
                        "outputs": {
                            "cluster_endpoint": {"value": "https://127.0.0.1:6443", "sensitive": False},
                            "db_password": {"value": "SuperSecret123!", "sensitive": True},
                        },
                    }
                }),
                stderr="",
                duration_seconds=0.05,
                command=args,
                timed_out=False,
            )
        return SimpleNamespace(returncode=0, stdout='{"valid": true, "diagnostics": []}', stderr="", duration_seconds=0.05, command=args, timed_out=False)

    monkeypatch.setattr(subprocess, "run", _fake_subprocess_run)
    monkeypatch.setattr(tf.executor, "run_cli", _fake_run_cli)

    assert tf.health_check().status == AdapterHealthStatus.LIVE

    # RBAC blocks observer from planning
    with pytest.raises(AuthorizationError):
        reg.execute("terraform", OperationRequest(operation="plan", actor=obs, environment="local"))

    init_res = reg.execute("terraform", OperationRequest(operation="init", actor=admin, environment="local"))
    assert init_res.status == "SUCCEEDED"
    assert init_res.execution_mode == "LIVE"
    assert init_res.job_id is not None

    plan_res = reg.execute("terraform", OperationRequest(operation="plan", actor=admin, environment="local", params={"node_count": 3}))
    plan_id = plan_res.data["plan_id"]
    assert plan_res.data["requires_approval_before_apply"] is True

    # Apply without explicit confirm=True must fail
    with pytest.raises(ValidationError):
        reg.execute("terraform", OperationRequest(operation="apply", actor=admin, environment="local", params={"plan_id": plan_id}, confirm=False))

    # Apply with confirm=True succeeds
    apply_res = reg.execute("terraform", OperationRequest(operation="apply", actor=admin, environment="local", params={"plan_id": plan_id}, confirm=True))
    assert apply_res.status == "SUCCEEDED"
    assert apply_res.data["serial"] == 1
    assert apply_res.job_id is not None

    # Unauthorized role cannot inspect Terraform state
    with pytest.raises(AuthorizationError):
        reg.execute("terraform", OperationRequest(operation="state_show", actor=obs, environment="local"))

    # Authorized admin state_show MUST still redact sensitive outputs
    st_res = reg.execute("terraform", OperationRequest(operation="state_show", actor=admin, environment="local"))
    outputs = st_res.data["state"]["values"]["outputs"]
    assert outputs["cluster_endpoint"]["value"] == "https://127.0.0.1:6443"
    assert outputs["db_password"]["value"] == "[REDACTED_SENSITIVE]"
    assert "SuperSecret123!" not in json.dumps(st_res.to_dict())

    # Destroy requires matching env confirmation string
    with pytest.raises(ValidationError):
        reg.execute("terraform", OperationRequest(operation="destroy", actor=admin, environment="local", params={"confirm_env_text": "wrong"}, confirm=True))


def test_kubernetes_adapter_pdb_safety_system_pods_and_drain(tmp_path, monkeypatch):
    svc, admin, dev, obs = _setup(tmp_path)
    mode = {"v": "live"}
    k8s = KubernetesAdapter(svc.store, svc.job_service, mode_fn=lambda: mode["v"])
    reg = IntegrationRegistry(svc.store)
    reg.register(k8s)

    # Misconfigured kubeconfig triggers MISCONFIGURED health check
    bad_kc = tmp_path / "bad_kc"
    bad_kc.write_text("bad_yaml: true\n", encoding="utf-8")
    monkeypatch.setenv("KUBECONFIG", str(bad_kc))
    assert k8s.health_check().status == AdapterHealthStatus.MISCONFIGURED

    # Critical system pod deletion is blocked regardless of role
    with pytest.raises(AuthorizationError):
        reg.execute(
            "kubernetes",
            OperationRequest(
                operation="delete_pod",
                actor=admin,
                environment="local",
                params={"namespace": "kube-system", "pod_name": "coredns-abc123"},
                confirm=True,
            ),
        )

    # Mock KubernetesSDKExecutor clients for live drain + PDB safety verification
    monkeypatch.setattr(k8s.executor, "validate_kubeconfig_file", lambda: (True, str(bad_kc)))

    pdb_state = {"disruptions_allowed": 0}
    patched_nodes = []
    evicted_pods = []

    class _FakeCore:
        def get_api_resources(self, **kw):
            return SimpleNamespace(resources=["pods", "nodes"])

        def list_node(self, **kw):
            return SimpleNamespace(items=[
                SimpleNamespace(
                    metadata=SimpleNamespace(name="worker-1"),
                    spec=SimpleNamespace(unschedulable=False),
                    status=SimpleNamespace(
                        conditions=[SimpleNamespace(type="Ready", status="True")],
                        node_info=SimpleNamespace(kubelet_version="v1.29.4"),
                    ),
                ),
                SimpleNamespace(
                    metadata=SimpleNamespace(name="worker-2"),
                    spec=SimpleNamespace(unschedulable=False),
                    status=SimpleNamespace(
                        conditions=[SimpleNamespace(type="Ready", status="True")],
                        node_info=SimpleNamespace(kubelet_version="v1.29.4"),
                    ),
                ),
            ])

        def read_node(self, name):
            return SimpleNamespace(metadata=SimpleNamespace(name=name), spec=SimpleNamespace(unschedulable=False))

        def patch_node(self, name, body):
            patched_nodes.append((name, body))

        def list_pod_for_all_namespaces(self, **kw):
            return SimpleNamespace(items=[
                SimpleNamespace(
                    metadata=SimpleNamespace(
                        name="api-pod-1",
                        namespace="cloudforge-local",
                        labels={"app": "cloudforge-api"},
                        owner_references=[],
                    )
                ),
                SimpleNamespace(
                    metadata=SimpleNamespace(
                        name="kube-proxy-x1",
                        namespace="kube-system",
                        labels={},
                        owner_references=[SimpleNamespace(kind="DaemonSet")],
                    )
                ),
            ])

        def create_namespaced_pod_eviction(self, name, ns, body):
            evicted_pods.append(f"{ns}/{name}")

    class _FakePolicy:
        def list_pod_disruption_budget_for_all_namespaces(self, **kw):
            return SimpleNamespace(items=[
                SimpleNamespace(
                    metadata=SimpleNamespace(name="api-pdb", namespace="cloudforge-local"),
                    spec=SimpleNamespace(selector=SimpleNamespace(match_labels={"app": "cloudforge-api"})),
                    status=SimpleNamespace(disruptions_allowed=pdb_state["disruptions_allowed"]),
                )
            ])

    fake_client_mod = SimpleNamespace(
        V1Eviction=lambda **kw: SimpleNamespace(**kw),
        V1ObjectMeta=lambda **kw: SimpleNamespace(**kw),
        V1DeleteOptions=lambda **kw: SimpleNamespace(**kw),
    )
    fake_ver = SimpleNamespace(get_code=lambda **kw: SimpleNamespace(git_version="v1.29.4"))
    monkeypatch.setattr(k8s.executor, "_clients", lambda: (fake_client_mod, fake_ver, _FakeCore(), SimpleNamespace(), _FakePolicy(), SimpleNamespace()))

    # PDB with disruptions_allowed=0 MUST block drain!
    with pytest.raises(PreconditionError, match="PodDisruptionBudget|PDB"):
        reg.execute(
            "kubernetes",
            OperationRequest(operation="drain_node", actor=admin, environment="local", params={"node_name": "worker-1"}, confirm=True),
        )
    assert patched_nodes == []

    # When PDB allows 1 disruption, drain cordons worker-1 and evicts api-pod-1 (skipping DaemonSet)
    pdb_state["disruptions_allowed"] = 1
    drain_res = reg.execute(
        "kubernetes",
        OperationRequest(operation="drain_node", actor=admin, environment="local", params={"node_name": "worker-1"}, confirm=True),
    )
    assert drain_res.status == "SUCCEEDED"
    assert drain_res.execution_mode == "LIVE"
    assert evicted_pods == ["cloudforge-local/api-pod-1"]
    assert drain_res.data["migrated_pods_count"] == 1


def test_helm_adapter_context_validation_and_dry_run(tmp_path, monkeypatch):
    svc, admin, dev, obs = _setup(tmp_path)
    mode = {"v": "live"}
    helm = HelmAdapter(svc.store, svc.job_service, mode_fn=lambda: mode["v"])
    reg = IntegrationRegistry(svc.store)
    reg.register(helm)

    # Invalid release name rejected
    with pytest.raises(ValidationError):
        reg.execute("helm", OperationRequest(operation="install", actor=admin, environment="local", params={"release_name": "INVALID_UPPER!"}))

    # Context mismatch refuses live cluster install/upgrade
    kc = tmp_path / "kc.yaml"
    kc.write_text("apiVersion: v1\nkind: Config\ncurrent-context: kind-staging\n", encoding="utf-8")
    monkeypatch.setenv("KUBECONFIG", str(kc))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/helm")

    with pytest.raises(PreconditionError, match="context mismatch"):
        reg.execute(
            "helm",
            OperationRequest(
                operation="install",
                actor=admin,
                environment="local",
                params={"release_name": "cloudforge-api", "kube_context": "prod-eks"},
            ),
        )

    # Matching context with dry-run executes helm upgrade/install safely without DB write
    monkeypatch.setattr(
        helm.executor,
        "run_cli",
        lambda args, **kw: SimpleNamespace(returncode=0, stdout="STATUS: pending-install", stderr="", duration_seconds=0.1, command=args, timed_out=False),
    )
    dry_res = reg.execute(
        "helm",
        OperationRequest(
            operation="install",
            actor=admin,
            environment="local",
            params={"release_name": "cloudforge-api", "kube_context": "kind-staging"},
            dry_run=True,
        ),
    )
    assert dry_res.data["dry_run"] is True
    assert dry_res.provenance == "HYPOTHETICAL_ESTIMATE"

    # Production uninstall blocked for non-admin Developer
    with pytest.raises(AuthorizationError):
        reg.execute(
            "helm",
            OperationRequest(
                operation="uninstall",
                actor=dev,
                environment="production",
                params={"release_name": "cloudforge-api", "confirm_text": "cloudforge-api"},
                confirm=True,
            ),
        )
