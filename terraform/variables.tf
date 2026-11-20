# CloudForge-IaC: Variables Definition

variable "environment" {
  description = "Deployment target environment (local or production)"
  type        = string
  default     = "local"

  validation {
    condition     = contains(["local", "staging", "production"], var.environment)
    error_message = "Environment must be one of: local, staging, production."
  }
}

variable "cluster_name" {
  description = "Name of the target Kubernetes cluster"
  type        = string
  default     = "cloudforge-platform"
}

variable "kubeconfig_path" {
  description = "Path to the kubeconfig authentication file"
  type        = string
  default     = "~/.kube/config"
}

variable "node_count" {
  description = "Number of worker nodes in the cluster"
  type        = number
  default     = 3
}

variable "instance_type" {
  description = "Compute instance type for nodes (cloud mode)"
  type        = string
  default     = "m6i.xlarge"
}

variable "enable_autoscaler" {
  description = "Enable Horizontal Pod Autoscaler and Cluster Autoscaler"
  type        = bool
  default     = true
}

variable "vault_address" {
  description = "HashiCorp Vault API endpoint"
  type        = string
  default     = "http://127.0.0.1:8200"
}

variable "vault_token" {
  description = "Root or administrative token for Vault operations"
  type        = string
  default     = "root"
  sensitive   = true
}

variable "vault_default_lease_ttl" {
  description = "Default TTL duration for dynamic secrets (e.g., 300s, 1h)"
  type        = string
  default     = "300s"
}

variable "vault_max_lease_ttl" {
  description = "Maximum TTL duration before forced rotation"
  type        = string
  default     = "24h"
}

variable "prometheus_scrape_interval" {
  description = "Metrics polling interval for Prometheus agent"
  type        = string
  default     = "15s"
}

variable "metrics_retention_days" {
  description = "Storage retention duration for metrics data"
  type        = number
  default     = 30
}
