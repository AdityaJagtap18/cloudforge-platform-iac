# Module: HashiCorp Vault Secrets Engine

variable "environment" { type = string }
variable "vault_address" { type = string }
variable "default_lease_ttl" { type = string }
variable "max_lease_ttl" { type = string }

resource "vault_mount" "kvv2" {
  path        = "secret"
  type        = "kv"
  options     = { version = "2" }
  description = "KV Version 2 Secret Engine for Application Configs"
}

resource "vault_mount" "transit" {
  path        = "transit"
  type        = "transit"
  description = "Transit Encryption Engine for Envelope Encryption & Tokenization"
}

resource "vault_transit_secret_backend_key" "platform_key" {
  backend = vault_mount.transit.path
  name    = "platform-data-key"
  type    = "aes256-gcm96"
}

resource "vault_policy" "platform_read_policy" {
  name = "platform-read-policy"

  policy = <<EOT
path "secret/data/*" {
  capabilities = ["read"]
}
path "transit/encrypt/platform-data-key" {
  capabilities = ["update"]
}
path "transit/decrypt/platform-data-key" {
  capabilities = ["update"]
}
EOT
}

output "vault_endpoint" {
  value = var.vault_address
}

output "transit_key_name" {
  value = vault_transit_secret_backend_key.platform_key.name
}
