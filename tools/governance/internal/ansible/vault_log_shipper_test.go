package ansible

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type composeShipperDoc struct {
	Services map[string]struct {
		Image       string   `yaml:"image"`
		Container   string   `yaml:"container_name"`
		Profiles    []string `yaml:"profiles"`
		Command     []string `yaml:"command"`
		Volumes     []string `yaml:"volumes"`
		NetworkMode string   `yaml:"network_mode"`
		UsernsMode  string   `yaml:"userns_mode"`
	} `yaml:"services"`
}

type topologyLogRendezvousDoc struct {
	HostLogRendezvous struct {
		NetworkName   string `yaml:"network_name"`
		LokiPushPort  int    `yaml:"loki_push_port"`
		LokiPushPath  string `yaml:"loki_push_path"`
		PKIRootCAPath string `yaml:"pki_root_ca_path"`
		Registry      struct {
			Mount            string `yaml:"vault_kv_mount"`
			Path             string `yaml:"vault_kv_path"`
			CIDRField        string `yaml:"cidr_field"`
			IPField          string `yaml:"ip_field"`
			ServerNamesField string `yaml:"server_names_field"`
		} `yaml:"registry"`
	} `yaml:"host_log_rendezvous"`
}

// TestVaultServerLogFileAndAlloyComposeContract verifies Vault server log rotation, Alloy shipper compose isolation, and rendezvous topology wiring.
func TestVaultServerLogFileAndAlloyComposeContract(t *testing.T) {
	ansibleDir := mustResolveAnsibleDir(t)
	repoRoot := filepath.Dir(ansibleDir)

	vaultHCLBytes, err := os.ReadFile(filepath.Join(ansibleDir, "roles", "workstation_libvirt", "templates", "vault.hcl.j2"))
	if err != nil {
		t.Fatalf("read vault.hcl.j2: %v", err)
	}
	vaultHCL := string(vaultHCLBytes)
	for _, want := range []string{
		`log_file`,
		`"/opt/vault/logs/vault.log"`,
		`log_rotate_duration`,
		`"24h"`,
		`log_rotate_max_files = 14`,
	} {
		if !strings.Contains(vaultHCL, want) {
			t.Errorf("vault.hcl.j2 missing %q", want)
		}
	}

	compose := mustReadYAML[composeShipperDoc](t, filepath.Join(repoRoot, "compose.yml"))
	vaultSvc, ok := compose.Services["vault-server"]
	if !ok {
		t.Fatalf("compose.yml missing vault-server service")
	}
	if !slices.Contains(vaultSvc.Volumes, "./vault/logs:/opt/vault/logs") {
		t.Errorf("compose.yml vault-server volumes = %v, want ./vault/logs:/opt/vault/logs", vaultSvc.Volumes)
	}
	assertAlloyShipperCompose(t, compose)

	topo := mustReadYAML[topologyLogRendezvousDoc](t, filepath.Join(repoRoot, "workstation-topology.yaml"))
	if topo.HostLogRendezvous.NetworkName != "host-log-rendezvous" ||
		topo.HostLogRendezvous.LokiPushPort == 0 ||
		topo.HostLogRendezvous.LokiPushPath == "" ||
		topo.HostLogRendezvous.PKIRootCAPath == "" ||
		topo.HostLogRendezvous.Registry.CIDRField == "" ||
		topo.HostLogRendezvous.Registry.IPField == "" ||
		topo.HostLogRendezvous.Registry.ServerNamesField == "" {
		t.Errorf("workstation-topology.yaml host_log_rendezvous incomplete: %+v", topo.HostLogRendezvous)
	}

	alloyTplBytes, err := os.ReadFile(filepath.Join(ansibleDir, "roles", "workstation_host_telemetry", "templates", "alloy-config.alloy.j2"))
	if err != nil {
		t.Fatalf("read alloy-config.alloy.j2: %v", err)
	}
	alloyTpl := string(alloyTplBytes)
	for _, want := range []string{`ca_file     = "/etc/alloy/pki-root-ca.pem"`, `server_name`} {
		if !strings.Contains(alloyTpl, want) {
			t.Errorf("alloy-config.alloy.j2 missing %q", want)
		}
	}
	assertLogRendezvousNetworkUsesInjectedHostIP(t, ansibleDir)
}

func assertLogRendezvousNetworkUsesInjectedHostIP(t *testing.T, ansibleDir string) {
	t.Helper()
	netXMLPath := filepath.Join(ansibleDir, "roles", "workstation_host_telemetry", "templates", "host-log-rendezvous-network.xml.j2")
	netXMLBytes, err := os.ReadFile(netXMLPath)
	if err != nil {
		t.Fatalf("read host-log-rendezvous-network.xml.j2: %v", err)
	}
	netXML := string(netXMLBytes)
	if !strings.Contains(netXML, "workstation_host_telemetry_log_rendezvous_host_ip") {
		t.Errorf("host-log-rendezvous-network.xml.j2 must use injected workstation_host_telemetry_log_rendezvous_host_ip")
	}
	if strings.Contains(netXML, "_workstation_host_telemetry_log_rendezvous_host_ip") {
		t.Errorf("host-log-rendezvous-network.xml.j2 must not reference removed _workstation_host_telemetry_log_rendezvous_host_ip")
	}

	tasksPath := filepath.Join(ansibleDir, "roles", "workstation_host_telemetry", "tasks", "main.yaml")
	tasksBytes, err := os.ReadFile(tasksPath)
	if err != nil {
		t.Fatalf("read workstation_host_telemetry tasks/main.yaml: %v", err)
	}
	if strings.Contains(string(tasksBytes), "_workstation_host_telemetry_log_rendezvous_host_ip") {
		t.Errorf("workstation_host_telemetry/tasks/main.yaml must not splice octets into _workstation_host_telemetry_log_rendezvous_host_ip")
	}
}

func assertAlloyShipperCompose(t *testing.T, compose composeShipperDoc) {
	t.Helper()
	shipper, ok := compose.Services["vault-log-shipper"]
	if !ok {
		t.Fatalf("compose.yml missing vault-log-shipper service")
	}
	if shipper.Image != "docker.io/grafana/alloy:v1.10.0" {
		t.Errorf("vault-log-shipper image = %q, want docker.io/grafana/alloy:v1.10.0", shipper.Image)
	}
	if !slices.Equal(shipper.Profiles, []string{"host-log-shipper"}) {
		t.Errorf("vault-log-shipper profiles = %v, want [host-log-shipper]", shipper.Profiles)
	}
	if shipper.NetworkMode != "host" || shipper.UsernsMode != "keep-id" {
		t.Errorf("vault-log-shipper network_mode=%q userns_mode=%q, want host and keep-id", shipper.NetworkMode, shipper.UsernsMode)
	}
	if !slices.Contains(shipper.Command, "--storage.path=/var/lib/alloy") {
		t.Errorf("vault-log-shipper command = %v, want --storage.path=/var/lib/alloy", shipper.Command)
	}
	for _, wantVol := range []string{
		"./vault/logs:/opt/vault/logs:ro",
		"./vault/alloy/config.alloy:/etc/alloy/config.alloy:ro",
		"./vault/alloy/pki-root-ca.pem:/etc/alloy/pki-root-ca.pem:ro",
		"./vault/alloy/data:/var/lib/alloy",
	} {
		if !slices.Contains(shipper.Volumes, wantVol) {
			t.Errorf("vault-log-shipper volumes = %v, missing %q", shipper.Volumes, wantVol)
		}
	}
	assertAlloyShipperVolumeIsolation(t, shipper.Volumes)
}

func assertAlloyShipperVolumeIsolation(t *testing.T, volumes []string) {
	t.Helper()
	for _, vol := range volumes {
		if strings.HasSuffix(vol, ":z") || strings.HasSuffix(vol, ":Z") {
			t.Errorf("vault-log-shipper volume %q must not declare :z or :Z", vol)
		}
		if strings.Contains(vol, "./vault/audit") || strings.Contains(vol, "./vault/tls") {
			t.Errorf("vault-log-shipper volume %q must not mount vault/audit or vault/tls", vol)
		}
	}
}
