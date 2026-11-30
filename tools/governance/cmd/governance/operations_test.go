package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/topology"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/ui"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/vault"
)

// newOperationsApp constructs an operational test app with predetermined prompt answers and proxy identities.
// The Vault operator client MUST receive local CA fixtures via withLocalCA because offline client initialization requires TLS files.
func newOperationsApp(t *testing.T, answer string, withLocalCA bool, identities map[string]topology.ProxyIdentity) *app {
	t.Helper()
	a := &app{
		root: t.TempDir(),
		home: t.TempDir(),
		topology: topology.VaultTopology{
			BastionVault: topology.BastionVault{LoopbackIP: "127.0.0.1", PublishIP: "192.0.2.10", APIPort: 8200},
			OperatorVaultProxy: topology.OperatorVaultProxy{
				UserConfigDir:    ".config/vault-proxy",
				PlaceholderToken: "proxy-supplied",
				Identities:       identities,
			},
		},
		out: ui.New(io.Discard, io.Discard),
		in:  bufio.NewReader(strings.NewReader(answer + "\n")),
	}
	if withLocalCA {
		if err := vault.GenerateTLS(a.newVaultPaths().TLSDir(), a.newBastionVaultListeners()); err != nil {
			t.Fatalf("GenerateTLS: %v", err)
		}
	}
	return a
}

func administratorOnly() map[string]topology.ProxyIdentity {
	return map[string]topology.ProxyIdentity{string(topology.AccessRoleAdministrator): {ListenPort: 8212}}
}

func rotatorOnly() map[string]topology.ProxyIdentity {
	return map[string]topology.ProxyIdentity{string(topology.AccessRoleCredentialRotator): {ListenPort: 8213}}
}

func assertOperationError(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Fatalf("error = %v, want nil", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Fatalf("error = %v, want a message containing %q", err, want)
	}
}

func TestRevokeRootTokenStopsAtTheFirstMissingPrerequisite(t *testing.T) {
	tests := []struct {
		name        string
		answer      string
		withLocalCA bool
		identities  map[string]topology.ProxyIdentity
		want        string
	}{
		{name: "cancelled", answer: "n", identities: administratorOnly()},
		{name: "no administrator identity", answer: "y", identities: rotatorOnly(), want: "access_tier administrator"},
		{name: "no local CA", answer: "y", identities: administratorOnly(), want: "vault: build client"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newOperationsApp(t, tt.answer, tt.withLocalCA, tt.identities)
			assertOperationError(t, a.revokeRootToken(context.Background()), tt.want)
		})
	}
}

func TestRevokeRootTokenRequiresTheStoredRootToken(t *testing.T) {
	a := newOperationsApp(t, "y", true, administratorOnly())
	if err := a.revokeRootToken(context.Background()); !errors.Is(err, vault.ErrNoRootToken) {
		t.Fatalf("revokeRootToken error = %v, want vault.ErrNoRootToken", err)
	}
}

func TestNewRotationClientResolvesTheCredentialRotatorIdentity(t *testing.T) {
	tests := []struct {
		name       string
		identities map[string]topology.ProxyIdentity
		want       string
	}{
		{name: "no credential-rotator identity", identities: administratorOnly(), want: "access_tier credential-rotator"},
		{name: "no client certificate", identities: rotatorOnly(), want: "credential-rotator/client.pem"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newOperationsApp(t, "", false, tt.identities).newRotationClient()
			assertOperationError(t, err, tt.want)
		})
	}
}

func TestGenerateRootTokenStopsAtTheFirstMissingPrerequisite(t *testing.T) {
	breakGlassOnly := map[string]topology.ProxyIdentity{"break-glass-root": {ListenPort: 8223}}
	tests := []struct {
		name        string
		answer      string
		withLocalCA bool
		identities  map[string]topology.ProxyIdentity
		want        string
	}{
		{name: "cancelled", answer: "n", identities: breakGlassOnly},
		{name: "no break-glass-root identity", answer: "y", identities: administratorOnly(), want: "access_tier break-glass-root"},
		{name: "no break-glass-root client cert", answer: "y", identities: breakGlassOnly, want: "break-glass-root/client.pem"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newOperationsApp(t, tt.answer, tt.withLocalCA, tt.identities)
			assertOperationError(t, a.generateRootToken(context.Background()), tt.want)
		})
	}
}

func TestBreakGlassUnauthCommandAndMenuRegistered(t *testing.T) {
	a := &app{out: ui.New(io.Discard, io.Discard)}
	cmd, _, err := a.newVaultCmd().Find([]string{"break-glass-unauth"})
	if err != nil || cmd == nil || cmd.Name() != "break-glass-unauth" {
		t.Errorf("vault subcommand = %v, %v, want break-glass-unauth", cmd, err)
	}
	labels := menuLabels(a.buildVaultMenuOptions())
	if !slices.ContainsFunc(labels, func(label string) bool { return strings.Contains(label, "Unauthenticated Break-Glass") }) {
		t.Errorf("vault menu labels = %q, want Unauthenticated Break-Glass option", labels)
	}
}

func TestBreakGlassUnauthTrapsSIGHUP(t *testing.T) {
	raw, err := os.ReadFile("operations.go")
	if err != nil {
		t.Fatalf("read operations.go: %v", err)
	}
	if !strings.Contains(string(raw), "syscall.SIGHUP") {
		t.Error("operations.go breakGlassUnauthGenerateRoot does not trap syscall.SIGHUP")
	}
}

func TestGenerateVaultTLSIssuesTheLocalCAOnConfirmation(t *testing.T) {
	a := newOperationsApp(t, "y", false, administratorOnly())
	if err := a.generateVaultTLS(context.Background()); err != nil {
		t.Fatalf("generateVaultTLS: %v", err)
	}
	if _, err := os.Stat(a.newVaultPaths().TransportRootMLDSA87CACertFile()); err != nil {
		t.Errorf("ML-DSA-87 CA stat error = %v, want the issued CA", err)
	}
}

func TestEnsureLocalCAIssuesAMissingTerminatorClientCertificateUnderTheExistingCA(t *testing.T) {
	a := newOperationsApp(t, "", true, administratorOnly())
	tlsDir := a.newVaultPaths().TLSDir()
	clientCert := filepath.Join(tlsDir, "terminator-client.pem")
	caBefore, err := os.ReadFile(a.newVaultPaths().TransportRootMLDSA87CACertFile())
	if err != nil {
		t.Fatalf("read the ML-DSA-87 CA: %v", err)
	}
	if err := os.Remove(clientCert); err != nil {
		t.Fatalf("remove the terminator client certificate: %v", err)
	}

	if err := a.ensureLocalCA(context.Background()); err != nil {
		t.Fatalf("ensureLocalCA: %v", err)
	}
	if _, err := os.Stat(clientCert); err != nil {
		t.Errorf("terminator client certificate stat error = %v, want the issued certificate", err)
	}
	caAfter, err := os.ReadFile(a.newVaultPaths().TransportRootMLDSA87CACertFile())
	if err != nil {
		t.Fatalf("read the ML-DSA-87 CA: %v", err)
	}
	if !bytes.Equal(caAfter, caBefore) {
		t.Error("ensureLocalCA replaced the existing ML-DSA-87 CA")
	}
}

func TestGenerateVaultTLSReportsMissingListenerAddresses(t *testing.T) {
	a := newOperationsApp(t, "y", false, administratorOnly())
	a.topology.BastionVault = topology.BastionVault{}
	assertOperationError(t, a.generateVaultTLS(context.Background()), "valid loopback and publish IP addresses")
}

func TestVaultOperationsStopAtTheFirstMissingPrerequisite(t *testing.T) {
	operations := []struct {
		name          string
		run           func(*app, context.Context) error
		withoutSecret string
	}{
		{name: "enableVaultKV", run: (*app).enableVaultKV, withoutSecret: "vault: root token not found"},
		{name: "unsealVault", run: (*app).unsealVault, withoutSecret: "vault: unseal keys not found"},
	}
	for _, op := range operations {
		t.Run(op.name+" without a local CA", func(t *testing.T) {
			err := op.run(newOperationsApp(t, "", false, administratorOnly()), context.Background())
			assertOperationError(t, err, "vault: build client")
		})
		t.Run(op.name+" without a stored secret", func(t *testing.T) {
			err := op.run(newOperationsApp(t, "", true, administratorOnly()), context.Background())
			assertOperationError(t, err, op.withoutSecret)
		})
	}
}
