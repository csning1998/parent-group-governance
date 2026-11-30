package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type topologyIdentitiesDoc struct {
	OperatorVaultProxy struct {
		Identities map[string]struct {
			ListenPort int `yaml:"listen_port"`
		} `yaml:"identities"`
	} `yaml:"operator_vault_proxy"`
}

// TestBreakGlassRootIdentityContract verifies topology, Terraform policy, and vault-proxy-env declare break-glass-root without state backend access.
func TestBreakGlassRootIdentityContract(t *testing.T) {
	ansibleDir := mustResolveAnsibleDir(t)
	repoRoot := filepath.Dir(ansibleDir)

	assertTopologyDeclaresBreakGlassRoot(t, filepath.Join(repoRoot, "workstation-topology.yaml"))
	assertTerraformDeclaresBreakGlassRoot(t, filepath.Join(repoRoot, "terraform", "layers", "foundation-vault-bastion", "access-operator-proxy.tf"))
	assertVaultProxyEnvExcludesBreakGlassStateBackend(t, filepath.Join(ansibleDir, "roles", "workstation_vault_proxy", "templates", "vault-proxy-env.sh.j2"))
}

func assertTopologyDeclaresBreakGlassRoot(t *testing.T, path string) {
	t.Helper()
	topo := mustReadYAML[topologyIdentitiesDoc](t, path)
	identity, ok := topo.OperatorVaultProxy.Identities["break-glass-root"]
	if !ok {
		t.Fatalf("workstation-topology.yaml missing operator_vault_proxy.identities.break-glass-root")
	}
	if identity.ListenPort <= 0 {
		t.Errorf("break-glass-root listen_port = %d, want > 0", identity.ListenPort)
	}
}

func assertTerraformDeclaresBreakGlassRoot(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	content := string(raw)
	for _, want := range []string{
		`resource "vault_policy" "operator_break_glass_root"`,
		`sys/generate-root/attempt`,
		`sys/generate-root/update`,
		`"break-glass-root"`,
	} {
		if !strings.Contains(content, want) {
			t.Errorf("%s missing %q", filepath.Base(path), want)
		}
	}
}

func assertVaultProxyEnvExcludesBreakGlassStateBackend(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	content := string(raw)
	for _, want := range []string{
		`'break-glass-root'`,
		`name not in ['credential-rotator', 'break-glass-root']`,
	} {
		if !strings.Contains(content, want) {
			t.Errorf("%s missing %q", filepath.Base(path), want)
		}
	}
}
