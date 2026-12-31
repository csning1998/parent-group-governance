mock_provider "vault" {
  alias = "bastion"
}

mock_provider "random" {}

mock_provider "local" {}

override_data {
  target = data.vault_generic_secret.network_allocation
  values = {
    data = {
      domain_suffix        = "example.internal"
      stages               = "[\"production\", \"staging\"]"
      network_cidr         = "172.16.0.0/16"
      bastion_publish_cidr = "172.16.0.0/24"
      pod_network_cidr     = "10.64.0.0/10"
      service_network_cidr = "10.128.0.0/12"
      network_baseline     = "{\"host_vip_offset\":250,\"global_mac_prefix\":\"52:54:00\",\"global_mtu\":1450,\"global_mss\":1360,\"node_exporter_port\":9100,\"cidr_subnet_bits\":8,\"cidr_nat_offset\":124,\"cidr_index_max\":248}"
    }
  }
}

override_data {
  target = data.vault_generic_secret.vault_downstream_bootstrap
  values = {
    data = {
      endpoint       = "https://172.16.127.250:443"
      fqdn           = "vault.vault-downstream.production.example.internal"
      jwt_auth_mount = "platform-foundation-spire-child-jwt-svid-provider"
      jwt_audience   = "platform-foundation-vault-downstream-frontend"
    }
  }
}

override_data {
  target = data.local_file.vault_bastion_operator_ca
  values = {
    content = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
  }
}

override_data {
  target = data.local_file.vault_bastion_publish_ca
  values = {
    content = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
  }
}

override_resource {
  target = vault_pki_secret_backend_intermediate_set_signed.pki_constrained_set
  values = {
    imported_issuers = ["mock-issuer-id"]
  }
}

variables {
  gitlab_url                  = "https://gitlab.example.com"
  gitlab_top_level_group_path = "example-group"
}

run "platform_foundation_can_sign_downstream_ec_and_mldsa87_intermediates" {
  command = apply

  assert {
    condition     = lookup(local.tenant_acl_document["platform-foundation"].path, "pki-intermediate-vault-downstream/root/sign-intermediate", { capabilities = [] }).capabilities == ["create", "update"]
    error_message = "platform-foundation tenant ACL must grant create and update on pki-intermediate-vault-downstream/root/sign-intermediate."
  }

  assert {
    condition     = lookup(local.tenant_acl_document["platform-foundation"].path, "pki-intermediate-vault-downstream/issuer/ml-dsa-87/sign-intermediate", { capabilities = [] }).capabilities == ["create", "update"]
    error_message = "platform-foundation tenant ACL must grant create and update on pki-intermediate-vault-downstream/issuer/ml-dsa-87/sign-intermediate."
  }

  assert {
    condition     = jsondecode(vault_kv_secret_v2.registry_platform_vault_downstream_bootstrap.data_json).endpoint == "https://172.16.127.250:443"
    error_message = "registry_platform_vault_downstream_bootstrap must publish endpoint from Bastion Vault seed secret."
  }
}

run "rejects_malformed_vault_downstream_bootstrap" {
  command = plan

  override_data {
    target = data.vault_generic_secret.vault_downstream_bootstrap
    values = {
      data = {
        endpoint       = "http://not-https"
        fqdn           = "invalid"
        jwt_auth_mount = "bad/mount"
        jwt_audience   = ""
      }
    }
  }

  expect_failures = [
    terraform_data.vault_downstream_bootstrap_validation,
  ]
}
