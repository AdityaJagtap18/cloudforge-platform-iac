# CloudForge-IaC: Outputs Definition

output "cluster_endpoint" {
  description = "Kubernetes API server control plane endpoint"
  value       = module.kubernetes_cluster.cluster_endpoint
}

output "vault_active_address" {
  description = "HashiCorp Vault active service address"
  value       = module.vault.vault_endpoint
}

output "prometheus_service_url" {
  description = "Prometheus UI service URL"
  value       = module.monitoring.prometheus_url
}

output "grafana_dashboard_url" {
  description = "Grafana enterprise dashboard URL"
  value       = module.monitoring.grafana_url
}

output "environment_status" {
  description = "Summary of deployed platform tier"
  value = {
    environment        = var.environment
    nodes_provisioned  = var.node_count
    vault_lease_ttl    = var.vault_default_lease_ttl
    scrape_frequency   = var.prometheus_scrape_interval
    provisioning_sla   = "< 5 minutes single-command apply"
  }
}
