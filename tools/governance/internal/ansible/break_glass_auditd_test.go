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

// TestWorkstationLibvirtDeclaresBreakGlassAuditdRules verifies workstation_libvirt deploys and reloads auditd rules for break-glass config writes and key reads.
func TestWorkstationLibvirtDeclaresBreakGlassAuditdRules(t *testing.T) {
	ansibleDir := mustResolveAnsibleDir(t)
	roleDir := filepath.Join(ansibleDir, "roles", "workstation_libvirt")

	assertMainIncludesBreakGlassAuditd(t, filepath.Join(roleDir, "tasks", "main.yaml"))
	assertBreakGlassAuditdTask(t, filepath.Join(roleDir, "tasks", "G-break-glass-auditd.yaml"))
	assertBreakGlassAuditdTemplate(t, filepath.Join(roleDir, "templates", "workstation-vault-break-glass.rules.j2"))
}

func assertMainIncludesBreakGlassAuditd(t *testing.T, path string) {
	t.Helper()
	assertFileContainsAll(t, path, []string{"G-break-glass-auditd.yaml"})
}

func assertBreakGlassAuditdTask(t *testing.T, path string) {
	t.Helper()
	assertFileContainsAll(t, path, []string{
		"workstation-vault-break-glass.rules.j2",
		"/etc/audit/rules.d/workstation-vault-break-glass.rules",
		"0640",
		"augenrules --load",
	})
}

func assertBreakGlassAuditdTemplate(t *testing.T, path string) {
	t.Helper()
	assertFileContainsAll(t, path, []string{
		"workstation_libvirt_vault.config_path",
		"-p wa -k vault-break-glass-config",
		"break-glass-root/client-key.pem",
		"-p r -k vault-break-glass-key",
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
