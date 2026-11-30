package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVaultHCLOmitsPersistentUnauthenticatedGenerateRoot verifies vault.hcl.j2 does not permanently enable unauthenticated generate-root access.
func TestVaultHCLOmitsPersistentUnauthenticatedGenerateRoot(t *testing.T) {
	ansibleDir := mustResolveAnsibleDir(t)
	vaultHCLPath := filepath.Join(ansibleDir, "roles", "workstation_libvirt", "templates", "vault.hcl.j2")
	raw, err := os.ReadFile(vaultHCLPath)
	if err != nil {
		t.Fatalf("read %s: %v", vaultHCLPath, err)
	}
	if strings.Contains(string(raw), "enable_unauthenticated_access") {
		t.Errorf("%s still declares enable_unauthenticated_access; break-glass unauthenticated access must be transient only", filepath.Base(vaultHCLPath))
	}
}

// TestWorkstationLibvirtDeclaresBreakGlassAuditdRules verifies workstation_libvirt deploys and reloads auditd rules for vault.hcl writes alone.
func TestWorkstationLibvirtDeclaresBreakGlassAuditdRules(t *testing.T) {
	ansibleDir := mustResolveAnsibleDir(t)
	roleDir := filepath.Join(ansibleDir, "roles", "workstation_libvirt")

	assertFileContainsAll(t, filepath.Join(roleDir, "tasks", "main.yaml"), []string{
		"G-break-glass-auditd.yaml",
		"Section G. Monitor Bastion Vault break-glass config with auditd",
	})
	assertFileContainsAll(t, filepath.Join(roleDir, "tasks", "G-break-glass-auditd.yaml"), []string{
		"workstation-vault-break-glass.rules.j2",
		"/etc/audit/rules.d/workstation-vault-break-glass.rules",
		"0640",
		"augenrules --load",
	})

	tmplPath := filepath.Join(roleDir, "templates", "workstation-vault-break-glass.rules.j2")
	assertFileContainsAll(t, tmplPath, []string{
		"-a always,exit -F arch=b64",
		"-F path={{ workstation_libvirt_vault.config_path }}",
		"-F perm=wa -F key=vault-break-glass-config",
	})
	assertFileOmits(t, tmplPath, "break-glass-root/client-key.pem")
}

// TestWorkstationVaultProxyDeclaresBreakGlassKeyAuditdRule verifies workstation_vault_proxy deploys and reloads auditd rules for break-glass-root private key reads.
func TestWorkstationVaultProxyDeclaresBreakGlassKeyAuditdRule(t *testing.T) {
	ansibleDir := mustResolveAnsibleDir(t)
	roleDir := filepath.Join(ansibleDir, "roles", "workstation_vault_proxy")

	assertFileContainsAll(t, filepath.Join(roleDir, "tasks", "main.yaml"), []string{"F-break-glass-auditd.yaml"})
	assertFileContainsAll(t, filepath.Join(roleDir, "tasks", "F-break-glass-auditd.yaml"), []string{
		"workstation-vault-proxy-break-glass.rules.j2",
		"/etc/audit/rules.d/workstation-vault-proxy-break-glass.rules",
		"0640",
		"augenrules --load",
	})
	assertFileContainsAll(t, filepath.Join(roleDir, "templates", "workstation-vault-proxy-break-glass.rules.j2"), []string{
		"-a always,exit -F arch=b64",
		"-F path={{ _workstation_vault_proxy_base_dir }}/break-glass-root/client-key.pem",
		"-F perm=r -F key=vault-break-glass-key",
	})
}

func assertFileOmits(t *testing.T, path, forbidden string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if strings.Contains(string(raw), forbidden) {
		t.Errorf("%s must not contain %q", filepath.Base(path), forbidden)
	}
}

// TestReadmeDocumentsSplitBreakGlassAuditdOwnership verifies README.md matches the split auditd watch ownership across roles.
func TestReadmeDocumentsSplitBreakGlassAuditdOwnership(t *testing.T) {
	repoRoot := filepath.Dir(mustResolveAnsibleDir(t))
	assertFileContainsAll(t, filepath.Join(repoRoot, "README.md"), []string{
		"`workstation_libvirt` monitors `vault.hcl` writes and `workstation_vault_proxy` monitors `break-glass-root` key reads with `auditd`",
	})
}

func assertFileContainsAll(t *testing.T, path string, wants []string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	content := string(raw)
	for _, want := range wants {
		if !strings.Contains(content, want) {
			t.Errorf("%s missing %q", filepath.Base(path), want)
		}
	}
}
