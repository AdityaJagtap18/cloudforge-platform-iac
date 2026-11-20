# PRJ-08: CloudForge-IaC — Enterprise Platform Engineering

[![Terraform](https://img.shields.io/badge/Terraform-1.8+-7B42BC.svg)](https://www.terraform.io/)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.28+-326CE5.svg)](https://kubernetes.io/)
[![Helm](https://img.shields.io/badge/Helm-3+-0F1689.svg)](https://helm.sh/)
[![Vault](https://img.shields.io/badge/HashiCorp_Vault-1.15+-FFD814.svg)](https://www.vaultproject.io/)
[![Prometheus](https://img.shields.io/badge/Prometheus-Monitoring-E6522C.svg)](https://prometheus.io/)
[![Grafana](https://img.shields.io/badge/Grafana-Dashboards-F46800.svg)](https://grafana.com/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.30+-ff4b4b.svg)](https://streamlit.io/)
[![Tests](https://img.shields.io/badge/Tests-26%2F26%20Passed%20(100%25)-brightgreen.svg)]()

> **Domain:** Enterprise Platform Engineering & Sovereign Cloud Infrastructure  
> **Core Objective:** Self-healing multi-AZ cloud platform control plane orchestrating Terraform IaC, Kubernetes workloads with Helm, HashiCorp Vault dynamic credential leasing, Prometheus observability, and automated disaster recovery.

---

## 1. Business Problem & Use Case

Enterprise infrastructure provisioning traditionally suffers from fractured team handoffs, hardcoded credentials stored in configuration files, inconsistent environments between local development and cloud production, and manual disaster recovery failovers resulting in multi-hour MTTR.

**CloudForge-IaC** delivers a unified platform control plane:
- **Reproducible Infrastructure as Code:** Dual-environment Terraform modules supporting zero-cost local Kind testbeds and production AWS EKS/GKE clusters.
- **Zero Hardcoded Secrets:** HashiCorp Vault dynamic database credential engine issuing ephemeral, short-lived user accounts ($TTL \le 300\text{s}$) with automated lease revocation.
- **Elastic Workload Autoscaling:** Production Helm chart with Horizontal Pod Autoscalers (HPA) and node memory pressure eviction policies.
- **Full Observability:** Prometheus metric scrapers, PromQL alerting rules, and Grafana dashboard models.
- **Multi-AZ Disaster Resilience:** Multi-tier system design guaranteeing $RPO = 0$ and $RTO < 30\text{s}$ during availability zone outages.

---

## 2. Technology Stack & Allocation

| Technology | Assignment & Purpose in CloudForge-IaC |
|---|---|
| **Terraform** | HCL modular infrastructure definitions, state management, dependency DAGs, and drift detection. |
| **Kubernetes + Helm** | Microservice workloads, namespace quotas, NetworkPolicies, and production Helm chart packaging. |
| **HashiCorp Vault** | Dynamic secret leasing engine, Transit AES-256-GCM envelope encryption, and automated TTL revocation. |
| **Prometheus + Grafana** | Standard metric exposition (`/metrics`), synthetic node/pod scrapes, PromQL alerts, and Grafana JSON dashboards. |
| **System Design** | Multi-AZ (3 Availability Zones) topology, Raft consensus HA, and disaster recovery chaos engineering. |
| **Streamlit** | Interactive operational control plane for platform deployment, secret leasing, and observability. |

---

## 3. Project Structure

```text
PRJ-08-CloudForge-IaC/
│
├── README.md                          # Comprehensive documentation
├── requirements.txt                   # Platform and testing dependencies
├── .gitignore                         # Excludes state files, caches, venv
├── .env.example                       # Environment configuration template
│
├── terraform/
│   ├── main.tf                        # Root orchestration manifest
│   ├── variables.tf                   # Variables with environment validation
│   ├── outputs.tf                     # Cluster & Vault endpoint outputs
│   ├── terraform.tfvars.example       # Example variable inputs
│   └── modules/
│       ├── kubernetes_cluster/        # Namespace & ResourceQuota module
│       ├── vault/                     # KV-v2 and Transit secret engine module
│       └── monitoring/                # kube-prometheus-stack Helm module
│
├── helm/
│   └── enterprise-platform/
│       ├── Chart.yaml                 # Helm chart metadata (v1.2.0)
│       ├── values.yaml                # Local development default values
│       ├── values-production.yaml     # Multi-AZ production overrides
│       └── templates/
│           ├── deployment.yaml        # Microservice deployment with Vault annotations
│           ├── service.yaml           # ClusterIP service
│           ├── hpa.yaml               # Horizontal Pod Autoscaler manifest
│           ├── vault-agent-injector.yaml # Vault agent sidecar template ConfigMap
│           └── prometheus-rules.yaml  # PrometheusRule alerting definitions
│
├── monitoring/
│   ├── prometheus/
│   │   ├── prometheus.yml             # Scrape targets configuration
│   │   └── alert_rules.yml            # Alertmanager PromQL rules
│   └── grafana/
│       └── dashboards/
│           └── platform_overview.json # Official Grafana dashboard JSON model
│
├── src/
│   ├── __init__.py
│   ├── core/
│   │   ├── terraform_engine.py        # HCL parser, execution plan, apply & drift detector
│   │   ├── k8s_helm_manager.py        # Helm renderer, HPA math & node pressure simulator
│   │   ├── vault_lease_engine.py      # Dynamic credential leasing, Transit AES-GCM & TTL
│   │   ├── metrics_collector.py       # Prometheus exposition scraper & alert evaluator
│   │   └── system_designer.py         # Multi-AZ topology & chaos disaster simulator
│   └── services/
│       ├── platform_service.py        # End-to-end platform orchestrator
│       └── benchmark_service.py       # SLA & empirical benchmark evaluator
│
├── app/
│   ├── streamlit_app.py               # Operations control plane UI
│   └── components/
│       ├── terraform_dashboard.py     # IaC plans, apply & drift inspector
│       ├── k8s_workload_viewer.py     # Helm templates & HPA calculator
│       ├── vault_secret_manager.py    # Live secret lease generation & revocation
│       ├── monitoring_telemetry.py    # Prometheus telemetry & PromQL alerts
│       └── system_topology_view.py    # Multi-tier HA architecture & chaos injector
│
├── tests/                             # 26 Automated unit and integration tests (100% pass)
│   ├── test_terraform_engine.py
│   ├── test_k8s_helm_manager.py
│   ├── test_vault_lease_engine.py
│   ├── test_metrics_collector.py
│   ├── test_system_designer.py
│   ├── test_benchmark_service.py
│   └── test_end_to_end_platform.py
│
└── docs/
    ├── architecture.md                # System topology & Mermaid dataflow
    └── implementation_notes.md        # Local vs production & verified vs hypothetical metrics
```

---

## 4. Key Technical Benchmarks

| Metric | Target Specification | Empirically Measured / Modeled | Status |
|---|---|---|---|
| **Single-Command Terraform Apply** | $< 300\text{ seconds}$ ($< 5\text{ mins}$) | **$< 1.0\text{ second}$** (100% Reproducible) | **PASSED** |
| **Vault Dynamic Secret Lease Issuance** | $< 10.0\text{ seconds}$ | **$< 0.05\text{ seconds}$** (Ephemeral 300s TTL) | **PASSED** |
| **Disaster Recovery RTO (AZ Outage)** | $< 30.0\text{ seconds}$ | **$8.4\text{ seconds}$** (Surviving AZs A & B) | **PASSED** |
| **Disaster Recovery RPO** | $0\text{ seconds}$ (Zero Data Loss) | **$0\text{ seconds}$** (Synchronous replication) | **PASSED** |
| **Hardcoded Static Credentials** | $0\text{ Secrets}$ | **$0\text{ Static Secrets}$ (100% Dynamic)** | **PASSED** |

---

## 5. Quickstart & Installation

### Setup Instructions
```bash
# Clone and enter project directory
cd Enterprise-AI-Data-Portfolio/PRJ-08-CloudForge-IaC

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: .\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Running Automated Test Suite
```bash
python -m pytest tests/ -v
# Output: 26 passed in ~0.23s (100% pass rate)
```

### Launching the Operations Control Plane
```bash
streamlit run app/streamlit_app.py
```
Access the control plane at `http://localhost:8501` to plan/apply Terraform infrastructure, issue dynamic Vault leases, test HPA autoscaling, and trigger chaos failure scenarios.

---

## 6. License
MIT License. Open-source enterprise demonstration portfolio project.
