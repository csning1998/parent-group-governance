
# The registry publishes the facts which tenants consume, in place of terraform_remote_state on this layer.
# Only pgg layers running as administrator write the mount, hence a tenant cannot widen the facts which bind the tenant.
resource "vault_mount" "registry" {
  provider    = vault.bastion
  path        = "registry"
  type        = "kv"
  options     = { version = "2" }
  description = "Facts which parent-group-governance publishes to tenants. Tenants read, and only parent-group-governance writes."
}

# Each field stores one category in JSON, and a consumer decodes only the consumed field.
resource "vault_kv_secret_v2" "registry_platform_network_allocation" {
  provider = vault.bastion
  mount    = vault_mount.registry.path
  name     = "platform/network/allocation"
  data_json = jsonencode({
    domain_suffix                    = local.network_allocation.domain_suffix
    stage_domains                    = jsonencode(local.stage_domains)
    network_cidr                     = local.network_allocation.network_cidr
    bastion_publish_cidr             = local.network_allocation.bastion_publish_cidr
    pod_network_cidr                 = local.network_allocation.pod_network_cidr
    service_network_cidr             = local.network_allocation.service_network_cidr
    host_telemetry_scrape_cidr       = local.host_segment_cidrs.host_telemetry_scrape
    host_telemetry_scrape_ip         = local.host_telemetry_scrape_ip
    host_log_rendezvous_cidr         = local.host_segment_cidrs.host_log_rendezvous
    host_log_rendezvous_ip           = local.host_log_rendezvous_ip
    host_log_rendezvous_server_names = jsonencode(local.host_log_rendezvous_server_names)
    host_telemetry_scrape_ports = jsonencode({
      node_exporter_port    = local.workstation.host_telemetry_scrape.host_exporter_ports[0]
      libvirt_exporter_port = local.workstation.host_telemetry_scrape.host_exporter_ports[1]
      vault_metrics_port    = local.workstation.vault_bastion.metrics_port
    })
    network_baseline = jsonencode(local.network_baseline)
  })
}

resource "vault_kv_secret_v2" "registry_tenant_bastion" {
  for_each = local.tenants

  provider = vault.bastion
  mount    = vault_mount.registry.path
  name     = "${each.key}/bastion"
  data_json = jsonencode({
    vault = jsonencode({
      endpoint             = local.vault_bastion_url
      listener_ca_cert_pem = local.vault_bastion_listener_ca_bundle_pem
      approle_auth_mount   = vault_auth_backend.approle.path
    })
    pki = jsonencode({
      trust_anchors = {
        for algo, cert in vault_pki_secret_backend_root_cert.root : algo => cert.certificate
      }
      constrained_intermediates = {
        for name, mount in vault_mount.pki_constrained : name => {
          mount_path = mount.path
          root_ca_id = local.constrained_intermediates[name].root_ca_id
          issuer_certs = {
            for algo_key, _ in local.constrained_intermediate_algorithms : algo_key => vault_pki_secret_backend_root_sign_intermediate.pki_constrained_signed["${name}/${algo_key}"].certificate
          }
          assignable_policy = lookup(local.constrained_assignable_by_mount, name, null)
          bastion_roles     = lookup(local.constrained_bastion_roles_by_mount, name, [])
        } if local.constrained_intermediates[name].owner == each.key
      }
    })
    transit_unseal = jsonencode({
      mount_path = vault_mount.transit_unseal.path
      consumers = {
        for name, consumer in local.transit_unseal_consumers : name => {
          key_name    = vault_transit_secret_backend_key.transit_unseal[name].name
          policy_name = vault_policy.transit_unseal[name].name
        } if consumer.owner == each.key
      }
    })
    # Each key names an auth scope: owned for auth/<code>-* mounts, approle and gitlab for the shared mounts.
    assignable_policies = jsonencode(local.tenant_assignable[each.key])
  })
}

moved {
  from = vault_kv_secret_v2.registry_platform_vault_downstream_bootstrap[0]
  to   = vault_kv_secret_v2.registry_platform_vault_downstream_bootstrap
}

resource "vault_kv_secret_v2" "registry_platform_vault_downstream_bootstrap" {
  provider = vault.bastion
  mount    = vault_mount.registry.path
  name     = "platform/vault-downstream/bootstrap"
  data_json = jsonencode({
    endpoint       = local.vault_downstream_bootstrap.endpoint
    fqdn           = local.vault_downstream_bootstrap.fqdn
    jwt_auth_mount = local.vault_downstream_bootstrap.jwt_auth_mount
    jwt_audience   = local.vault_downstream_bootstrap.jwt_audience
    ca_cert_pem = join("\n", [
      for algo in sort(keys(vault_pki_secret_backend_root_cert.root)) : trimspace(vault_pki_secret_backend_root_cert.root[algo].certificate)
    ])
  })

  depends_on = [terraform_data.vault_downstream_bootstrap_validation]
}

# The tenant cannot rewrite the policy, because the tenant ACL does not grant any write on sys/policies/acl.
resource "vault_policy" "registry_reader" {
  for_each = local.tenants

  provider = vault.bastion
  name     = "registry-reader-${each.key}"
  policy = jsonencode({
    path = {
      "sys/internal/ui/mounts/${vault_mount.registry.path}" = { capabilities = ["read"] }
      "${vault_mount.registry.path}/data/${each.key}/*"     = { capabilities = ["read"] }
      "${vault_mount.registry.path}/data/platform/*"        = { capabilities = ["read"] }
    }
  })
}
