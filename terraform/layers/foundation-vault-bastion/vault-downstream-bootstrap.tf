
# Instance bootstrap coordinates reside in Bastion Vault because this repository is public.
# vault-downstream-bootstrap.example.json documents the required fields.
data "vault_generic_secret" "vault_downstream_bootstrap" {
  provider = vault.bastion
  path     = "secret/parent-group-governance/vault-downstream/bootstrap"
}

locals {
  vault_downstream_bootstrap_raw = nonsensitive(data.vault_generic_secret.vault_downstream_bootstrap.data)

  vault_downstream_bootstrap = {
    endpoint       = lookup(local.vault_downstream_bootstrap_raw, "endpoint", "")
    fqdn           = lookup(local.vault_downstream_bootstrap_raw, "fqdn", "")
    jwt_auth_mount = lookup(local.vault_downstream_bootstrap_raw, "jwt_auth_mount", "")
    jwt_audience   = lookup(local.vault_downstream_bootstrap_raw, "jwt_audience", "")
  }

  vault_downstream_bootstrap_valid = alltrue([
    can(regex("^https://[^/]+$", local.vault_downstream_bootstrap.endpoint)),
    can(regex(local.dns_name_pattern, local.vault_downstream_bootstrap.fqdn)),
    can(regex("^[a-z0-9][a-z0-9._-]*$", local.vault_downstream_bootstrap.jwt_auth_mount)),
    length(trimspace(local.vault_downstream_bootstrap.jwt_audience)) > 0,
  ])
}

resource "terraform_data" "vault_downstream_bootstrap_validation" {
  input = local.vault_downstream_bootstrap

  lifecycle {
    precondition {
      condition     = local.vault_downstream_bootstrap_valid
      error_message = "secret/parent-group-governance/vault-downstream/bootstrap MUST contain endpoint (https://<host>[:port]), DNS fqdn, jwt_auth_mount, and non-empty jwt_audience."
    }
  }
}
