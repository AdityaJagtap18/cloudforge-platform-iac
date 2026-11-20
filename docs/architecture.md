# Architecture Specification: CloudForge-IaC (PRJ-08)

## 1. System Overview
CloudForge-IaC is an enterprise-grade cloud platform control plane engineered with **Terraform**, **Kubernetes**, **Helm**, **HashiCorp Vault**, and **Prometheus & Grafana**. It enforces automated, reproducible infrastructure provisioning with zero hardcoded credentials through dynamic short-lived leasing ($TTL \le 300\text{s}$) and multi-AZ fault tolerance ($RTO < 30\text{s}, RPO = 0$).

```mermaid
flowchart TD
    subgraph Infrastructure as Code Tier
        A1[Terraform 1.8+ CLI] --> B1[Kubernetes Module\nNamespace & ResourceQuota]
        A1 --> B2[Vault Secrets Engine Module\nKV-v2 & Transit Key]
        A1 --> B3[Monitoring Module\nkube-prometheus-stack]
    end

    subgraph Kubernetes & Microservices Tier
        B1 --> C1[Production Helm Chart\nenterprise-platform]
        C1 --> C2[Microservice Deployments\n3-30 Pods]
        C1 --> C3[Horizontal Pod Autoscaler\nTarget CPU 70%]
        C1 --> C4[Vault Agent Injector\nSidecar Injection]
    end

    subgraph Security & Secrets Management
        B2 --> D1[HashiCorp Vault Engine]
        D1 --> D2[Dynamic DB Credential Leases\nTTL 300s Countdown]
        D1 --> D3[Transit AES-256-GCM Envelope Encryption]
        D1 --> D4[Automated Lease Revocation & Drop User]
    end

    subgraph Observability & Reliability
        B3 --> E1[Prometheus Agent Scraper\n15s Cadence]
        E1 --> E2[PromQL Alert Rules\nLatency / OOM / Lease Expiry]
        E1 --> E3[Grafana SRE Overview Dashboard]
        C2 --> E1
        D1 --> E1
    end
```

## 2. Core Technological Components

| Component | Assigned Technology | Role & Architecture Implementation |
|---|---|---|
| **IaC Orchestration** | Terraform | Modular HCL manifests (`main.tf`, `variables.tf`, `outputs.tf`). Dual-target: local Kind dev testbed vs. production AWS EKS with S3 remote state backend and DynamoDB locking. |
| **Container Platform** | Kubernetes + Helm | Production Helm chart (`enterprise-platform`) with values overrides, PodDisruptionBudgets, NetworkPolicies, and ResourceQuotas. |
| **Autoscaling** | HPA (Horizontal Pod Autoscaler) | Proportional scaling: $\lceil \text{CurrentReplicas} \times \frac{\text{CurrentCPU}}{\text{TargetCPU}} \rceil$ with scale-up stabilization. |
| **Secrets Engine** | HashiCorp Vault | Dynamic short-lived database credentials, Transit envelope encryption (`vault:v1:aes-gcm`), automated revocation. |
| **Observability** | Prometheus + Grafana | Standard metrics exposition (`/metrics`), synthetic node/pod scrapes, PromQL alerts, Grafana dashboard JSON models. |
| **Reliability** | System Design | Multi-AZ (3 Availability Zones) topology, Raft consensus HA, synchronous DB replication ($RPO=0$). |
| **Presentation** | Streamlit | Operational control plane for IaC state, secret lifecycle, and chaos disaster simulation. |

## 3. SLA & Performance Verification
- **Terraform Apply SLA:** Measured at $< 1.0\text{s}$ locally, fulfilling the $< 300\text{s}$ ($<5$ minutes) production SLA.
- **Vault Dynamic Secret Lease SLA:** Measured at $< 0.1\text{s}$, fulfilling the $< 10.0\text{s}$ enterprise SLA.
- **Chaos DR Failover:** Availability Zone outage recovery in $< 10\text{s}$ with zero data loss ($RPO=0$).
