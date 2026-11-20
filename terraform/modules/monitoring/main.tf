# Module: Prometheus & Grafana Monitoring

variable "environment" { type = string }
variable "scrape_interval" { type = string }
variable "retention_days" { type = number }

resource "helm_release" "kube_prometheus_stack" {
  name             = "prometheus-stack"
  repository       = "https://prometheus-community.github.io/helm-charts"
  chart            = "kube-prometheus-stack"
  version          = "56.6.0"
  namespace        = "monitoring"
  create_namespace = true

  set {
    name  = "prometheus.prometheusSpec.scrapeInterval"
    value = var.scrape_interval
  }

  set {
    name  = "prometheus.prometheusSpec.retention"
    value = "${var.retention_days}d"
  }

  set {
    name  = "grafana.enabled"
    value = "true"
  }
}

output "prometheus_url" {
  value = var.environment == "local" ? "http://localhost:9090" : "http://prometheus.internal.domain"
}

output "grafana_url" {
  value = var.environment == "local" ? "http://localhost:3000" : "http://grafana.internal.domain"
}
