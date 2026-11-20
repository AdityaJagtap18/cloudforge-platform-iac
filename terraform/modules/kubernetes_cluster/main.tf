# Module: Kubernetes Cluster

variable "environment" { type = string }
variable "cluster_name" { type = string }
variable "node_count" { type = number }
variable "instance_type" { type = string }
variable "enable_autoscaler" { type = bool }

resource "kubernetes_namespace" "platform_namespace" {
  metadata {
    name = "cloudforge-${var.environment}"
    labels = {
      environment = var.environment
      managed_by  = "terraform"
      tier        = "platform-core"
    }
  }
}

resource "kubernetes_resource_quota" "compute_quota" {
  metadata {
    name      = "compute-quota"
    namespace = kubernetes_namespace.platform_namespace.metadata[0].name
  }

  spec {
    hard = {
      "requests.cpu"    = "${var.node_count * 2}"
      "requests.memory" = "${var.node_count * 4}Gi"
      "limits.cpu"      = "${var.node_count * 4}"
      "limits.memory"   = "${var.node_count * 8}Gi"
      "pods"            = "50"
    }
  }
}

output "cluster_endpoint" {
  value = var.environment == "local" ? "https://127.0.0.1:6443" : "https://${var.cluster_name}.eks.amazonaws.com"
}

output "namespace" {
  value = kubernetes_namespace.platform_namespace.metadata[0].name
}
