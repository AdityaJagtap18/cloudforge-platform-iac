# CloudForge-IaC: Main Terraform Orchestration Manifest
# Supports both Local Development (Kind + Docker) and Production (AWS EKS / GKE)

terraform {
  required_version = ">= 1.8.0"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.30.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.13.0"
    }
    vault = {
      source  = "hashicorp/vault"
      version = "~> 4.2.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5.0"
    }
  }

  # Production S3 Backend with DynamoDB Locking (Commented for Local Dev)
  # backend "s3" {
  #   bucket         = "cloudforge-terraform-state-prod"
  #   key            = "platform/terraform.tfstate"
  #   region         = "us-east-1"
  #   dynamodb_table = "cloudforge-terraform-locks"
  #   encrypt        = true
  # }
}

provider "kubernetes" {
  config_path = var.kubeconfig_path
}

provider "helm" {
  kubernetes {
    config_path = var.kubeconfig_path
  }
}

provider "vault" {
  address = var.vault_address
  token   = var.vault_token
}

# Module: Kubernetes Cluster Infrastructure
module "kubernetes_cluster" {
  source           = "./modules/kubernetes_cluster"
  environment      = var.environment
  cluster_name     = var.cluster_name
  node_count       = var.node_count
  instance_type    = var.instance_type
  enable_autoscaler = var.enable_autoscaler
}

# Module: HashiCorp Vault Secrets Engine
module "vault" {
  source             = "./modules/vault"
  environment        = var.environment
  vault_address      = var.vault_address
  default_lease_ttl  = var.vault_default_lease_ttl
  max_lease_ttl      = var.vault_max_lease_ttl
  depends_on         = [module.kubernetes_cluster]
}

# Module: Prometheus & Grafana Monitoring Stack
module "monitoring" {
  source             = "./modules/monitoring"
  environment        = var.environment
  scrape_interval    = var.prometheus_scrape_interval
  retention_days     = var.metrics_retention_days
  depends_on         = [module.kubernetes_cluster]
}
