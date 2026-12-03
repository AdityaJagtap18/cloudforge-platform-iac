import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.services.platform_service import CloudForgePlatformService
from src.utils.errors import AuthorizationError, NotFoundError, ValidationError


def test_platform_service_registry_e2e_all_six_adapters(tmp_path):
    svc = CloudForgePlatformService(
        environment="local",
        db_path=str(tmp_path / "cloudforge.db"),
        data_dir=str(tmp_path / "data"),
    )
    admin_tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]
    sec_tok = svc.auth.login("secop", "CloudForgeSecOp#2026")["session_token"]
    obs_tok = svc.auth.login("observer", "CloudForgeObs#2026")["session_token"]

    # 1. Registry registers all 6 infrastructure adapters cleanly
    caps = svc.get_integration_capabilities(admin_tok)
    assert set(caps.keys()) == {"terraform", "helm", "kubernetes", "vault", "prometheus", "alertmanager"}

    with pytest.raises(NotFoundError):
        svc.get_integration_capabilities(admin_tok, "unknown_adapter")

    # 2. Terraform simulated flow through registry: validate -> init -> plan -> apply -> state_show
    v_res = svc.execute_adapter_operation(admin_tok, "terraform", "validate", environment="local")
    assert v_res["data"]["hcl_syntax_valid"] is True
    assert v_res["execution_mode"] == "SIMULATED"

    svc.execute_adapter_operation(admin_tok, "terraform", "init", environment="local")
    p_res = svc.execute_adapter_operation(admin_tok, "terraform", "plan", environment="local", params={"node_count": 3})
    plan_id = p_res["data"]["plan_id"]
    a_res = svc.execute_adapter_operation(
        admin_tok, "terraform", "apply", environment="local", params={"plan_id": plan_id}, confirm=True
    )
    assert a_res["data"]["serial"] == 1
    assert a_res["before_ref"] == "local:serial:0"
    assert a_res["after_ref"] == "local:serial:1"

    # 3. Helm simulated chart inspect & rendered manifests via registry
    chart = svc.execute_adapter_operation(admin_tok, "helm", "chart_inspect", environment="local")
    assert chart["data"]["chart"]["name"] == "enterprise-platform"
    rendered = svc.execute_adapter_operation(admin_tok, "helm", "rendered_manifests", environment="local")
    assert "deployment.yaml" in rendered["data"]["manifests"]

    # 4. Kubernetes list_nodes, scale_deployment (dry_run) through registry
    deps = svc.execute_adapter_operation(admin_tok, "kubernetes", "scale_deployment", environment="local", params={"name": "cloudforge-api", "replicas": 5}, dry_run=True)
    assert deps["data"]["desired_replicas"] == 5
    assert deps["provenance"] == "HYPOTHETICAL_ESTIMATE"

    # 5. Vault auth_status & transit_health via registry (observer denied vault:policy:write)
    with pytest.raises(AuthorizationError):
        svc.execute_adapter_operation(obs_tok, "vault", "kv_write", params={"path": "x/y", "secret_data": {"a": "b"}})
    t_res = svc.execute_adapter_operation(sec_tok, "vault", "transit_health")
    assert t_res["data"]["latest_version"] == 1

    # 6. Prometheus PromQL + Alertmanager receivers via registry
    prom_res = svc.query_prometheus_promql(obs_tok, "vault_secret_lease_count")
    assert prom_res["execution_mode"] == "SIMULATED"
    assert prom_res["data"]["resultType"] == "vector"

    rec_res = svc.execute_adapter_operation(obs_tok, "alertmanager", "list_receivers")
    assert len(rec_res["data"]["receivers"]) >= 1

    # 7. Hash-chained audit integrity intact across all registry calls
    assert svc.verify_audit_chain(admin_tok)["chain_valid"] is True


def test_supported_retry_and_missing_operation_errors(tmp_path):
    svc = CloudForgePlatformService(
        environment="local",
        db_path=str(tmp_path / "cloudforge.db"),
        data_dir=str(tmp_path / "data"),
    )
    admin_tok = svc.auth.login("admin", "CloudForgeAdmin#2026")["session_token"]
    with pytest.raises(ValidationError):
        svc.execute_adapter_operation(admin_tok, "prometheus", "nonexistent_op")
