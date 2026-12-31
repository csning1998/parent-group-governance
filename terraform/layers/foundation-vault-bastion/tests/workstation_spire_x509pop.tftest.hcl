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

run "workstation_spire_x509pop_pki" {
  command = apply

  assert {
    condition     = contains(keys(vault_mount.pki_constrained), "pki-leaf-spire-workstation")
    error_message = "constrained_intermediates must declare pki-leaf-spire-workstation mount"
  }

  assert {
    condition     = try(vault_pki_secret_backend_root_sign_intermediate.pki_constrained_signed["pki-leaf-spire-workstation/ec-p384"].max_path_length, -1) == 0
    error_message = "pki-leaf-spire-workstation intermediate must enforce max_path_length = 0"
  }

  assert {
    condition     = tolist(try(vault_pki_secret_backend_root_sign_intermediate.pki_constrained_signed["pki-leaf-spire-workstation/ec-p384"].permitted_dns_domains, [])) == tolist(["production.example.internal", "staging.example.internal"])
    error_message = "pki-leaf-spire-workstation must restrict permitted_dns_domains to local.stage_domains"
  }

  assert {
    condition     = tolist(try(vault_pki_secret_backend_root_sign_intermediate.pki_constrained_signed["pki-leaf-spire-workstation/ec-p384"].excluded_ip_ranges, [])) == tolist(["0.0.0.0/0", "::/0"])
    error_message = "pki-leaf-spire-workstation must exclude all IP SAN ranges"
  }

  assert {
    condition     = contains(keys(local.tenant_acl_document["platform-foundation"].path), "pki-leaf-spire-workstation/issue/platform-foundation-workstation")
    error_message = "platform-foundation tenant ACL must grant issue on pki-leaf-spire-workstation/issue/platform-foundation-workstation"
  }

  assert {
    condition     = !contains(keys(local.tenant_acl_document["platform-foundation"].path), "pki-leaf-spire-workstation/roles/platform-foundation-*")
    error_message = "platform-foundation tenant ACL must not grant manage on pki-leaf-spire-workstation/roles/platform-foundation-*"
  }

  assert {
    condition     = contains(keys(vault_policy.pki_constrained_assignable), "pki-leaf-spire-workstation-issuer-platform-foundation")
    error_message = "pki-leaf-spire-workstation must publish assignable issuer policy for platform-foundation"
  }

  assert {
    condition     = try(jsondecode(jsondecode(vault_kv_secret_v2.registry_tenant_bastion["platform-foundation"].data_json)["pki"])["constrained_intermediates"]["pki-leaf-spire-workstation"]["bastion_roles"], []) == ["platform-foundation-workstation"]
    error_message = "registry_tenant_bastion must expose bastion_roles = [\"platform-foundation-workstation\"] for pki-leaf-spire-workstation"
  }

  assert {
    condition     = vault_pki_secret_backend_role.spire_workstation_x509pop.name == "platform-foundation-workstation"
    error_message = "spire_workstation_x509pop role must be named platform-foundation-workstation"
  }

  assert {
    condition     = tolist(vault_pki_secret_backend_role.spire_workstation_x509pop.allowed_domains) == tolist(["platform-foundation-workstation.production.example.internal", "platform-foundation-workstation.staging.example.internal"])
    error_message = "spire_workstation_x509pop role must lock allowed_domains to platform-foundation-workstation.<stage domain>"
  }

  assert {
    condition     = vault_pki_secret_backend_role.spire_workstation_x509pop.allow_bare_domains == true && vault_pki_secret_backend_role.spire_workstation_x509pop.allow_subdomains == false
    error_message = "spire_workstation_x509pop role must allow bare domains only and forbid subdomains"
  }

  assert {
    condition     = vault_pki_secret_backend_role.spire_workstation_x509pop.client_flag == true && vault_pki_secret_backend_role.spire_workstation_x509pop.server_flag == false
    error_message = "spire_workstation_x509pop role must issue client-only certificates"
  }

  assert {
    condition     = tonumber(vault_pki_secret_backend_role.spire_workstation_x509pop.ttl) == 2592000 && tonumber(vault_pki_secret_backend_role.spire_workstation_x509pop.max_ttl) == 7776000
    error_message = "spire_workstation_x509pop role must enforce 30d default TTL and 90d max TTL"
  }

  assert {
    condition     = local.tenant_acl_document["platform-foundation"].path["pki-leaf-spire-workstation/roles/platform-foundation-workstation"].capabilities == ["read"]
    error_message = "platform-foundation tenant ACL must grant read-only access to the workstation attestation role"
  }

  assert {
    condition     = local.tenant_acl_document["platform-foundation"].path["pki-leaf-spire-workstation/issue/platform-foundation-workstation"].capabilities == ["create", "update"]
    error_message = "platform-foundation tenant ACL must grant create and update on the workstation attestation issue path"
  }

  assert {
    condition     = contains(keys(jsondecode(vault_policy.operator_administrator["administrator"].policy).path), "sys/mounts/pki-leaf-spire-workstation")
    error_message = "operator_administrator policy must include sys/mounts/pki-leaf-spire-workstation"
  }
}
