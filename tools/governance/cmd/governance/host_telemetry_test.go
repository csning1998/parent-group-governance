package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/config"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/topology"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/ui"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/vault"
)

const labelHostTelemetry = "[Host] Apply Host Telemetry Scrape Network"

// newHostTelemetryApp wires the issued tokens fixture to the registry location of the host telemetry segment.
func newHostTelemetryApp(t *testing.T) (*app, *issuedVault) {
	t.Helper()
	a, fakeVault, _ := newIssuedTokensApp(t, nil)
	a.topology.HostTelemetryScrape = topology.HostTelemetryScrape{Registry: topology.HostTelemetryRegistry{
		Mount:     "registry",
		Path:      "platform/network/allocation",
		CIDRField: "host_telemetry_scrape_cidr",
		IPField:   "host_telemetry_scrape_ip",
	}}
	return a, fakeVault
}

// TestBuildHostTelemetryPlaybookInjectsTheSegmentAndCoversTheAddress verifies the injected scrape network variables and confirms the publish listener certificate SAN includes the scrape IP.
func TestBuildHostTelemetryPlaybookInjectsTheSegmentAndCoversTheAddress(t *testing.T) {
	a, fakeVault := newHostTelemetryApp(t)
	fakeVault.secrets["registry/platform/network/allocation"] = map[string]any{
		"host_telemetry_scrape_cidr": "192.0.2.0/24",
		"host_telemetry_scrape_ip":   "192.0.2.1",
	}
	tlsDir := a.newVaultPaths().TLSDir()
	err := vault.GenerateTLS(tlsDir, vault.Listeners{Loopback: net.ParseIP("127.0.0.1"), Publish: net.ParseIP("192.0.2.10")})
	if err != nil {
		t.Fatalf("GenerateTLS: %v", err)
	}

	facts, err := config.DetectHostFacts()
	if err != nil {
		t.Fatalf("DetectHostFacts: %v", err)
	}
	pb, err := a.buildHostTelemetryPlaybook(context.Background())
	want := map[string]any{
		"workstation_host_telemetry_operator_user": facts.CurrentUname,
		"workstation_host_telemetry_repository":    a.root,
		"workstation_host_telemetry_scrape_cidr":   "192.0.2.0/24",
		"workstation_host_telemetry_scrape_ip":     "192.0.2.1",
	}
	if err != nil || pb.file != "playbooks/workstation_host_telemetry.yaml" || !maps.Equal(pb.extraVars, want) {
		t.Errorf("buildHostTelemetryPlaybook = %+v, %v, want the telemetry playbook with %v", pb, err, want)
	}
	cert := readPublishCert(t, tlsDir)
	if !slices.ContainsFunc(cert.IPAddresses, net.ParseIP("192.0.2.1").Equal) {
		t.Errorf("publish SAN = %v, want the host telemetry scrape address", cert.IPAddresses)
	}
}

// TestRunHostTelemetryPlaybookRunsTelemetryThenLibvirt verifies that applying host telemetry chains workstation_libvirt under the same privilege escalation prompt.
func TestRunHostTelemetryPlaybookRunsTelemetryThenLibvirt(t *testing.T) {
	f := newHostFixture(t, "example-become", "")
	telemetryApp, fakeVault := newHostTelemetryApp(t)
	f.a.topology = telemetryApp.topology
	f.a.credentials = telemetryApp.credentials
	f.a.issuedTokens = telemetryApp.issuedTokens
	f.a.home = telemetryApp.home
	fakeVault.secrets["registry/platform/network/allocation"] = map[string]any{
		"host_telemetry_scrape_cidr": "192.0.2.0/24",
		"host_telemetry_scrape_ip":   "192.0.2.1",
	}
	err := vault.GenerateTLS(f.a.newVaultPaths().TLSDir(), vault.Listeners{Loopback: net.ParseIP("127.0.0.1"), Publish: net.ParseIP("192.0.2.10")})
	if err != nil {
		t.Fatalf("GenerateTLS: %v", err)
	}

	if err := f.a.runHostTelemetryPlaybook(context.Background()); err != nil {
		t.Fatalf("runHostTelemetryPlaybook: %v", err)
	}
	want := []string{"playbooks/workstation_host_telemetry.yaml", "playbooks/workstation_libvirt.yaml"}
	if got := f.playbooks(t); !slices.Equal(got, want) {
		t.Errorf("playbooks = %q, want %q", got, want)
	}
}

func readPublishCert(t *testing.T, tlsDir string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tlsDir, "publish.pem"))
	if err != nil {
		t.Fatalf("read publish.pem: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("publish.pem lacks a PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse publish.pem: %v", err)
	}
	return cert
}

func TestBuildHostTelemetryPlaybookReportsAnUnpublishedSegment(t *testing.T) {
	a, _ := newHostTelemetryApp(t)

	_, err := a.buildHostTelemetryPlaybook(context.Background())
	if err == nil || !strings.Contains(err.Error(), "registry/platform/network/allocation") {
		t.Errorf("buildHostTelemetryPlaybook error = %v, want the unread registry path", err)
	}
}

func TestHostTelemetryIsAMenuOptionAndAHostCommand(t *testing.T) {
	a := &app{out: ui.New(io.Discard, io.Discard)}
	if labels := menuLabels(a.buildHostMenuOptions()); !slices.Contains(labels, labelHostTelemetry) {
		t.Errorf("menu labels = %q, want %q", labels, labelHostTelemetry)
	}
	cmd, _, err := a.newHostCmd().Find([]string{"apply-host-telemetry"})
	if err != nil || cmd.Name() != "apply-host-telemetry" {
		t.Errorf("host command = %v, %v, want apply-host-telemetry", cmd, err)
	}
}

func newHostLogRendezvousApp(t *testing.T, serverNamesRaw string) *app {
	t.Helper()
	a, fakeVault := newHostTelemetryApp(t)
	a.topology.HostLogRendezvous = topology.HostLogRendezvous{
		NetworkName:   "host-log-rendezvous",
		PKIRootCAPath: "pki-root/cert/ca",
		Registry: topology.HostLogRendezvousRegistry{
			Mount:            "registry",
			Path:             "platform/network/allocation",
			CIDRField:        "host_log_rendezvous_cidr",
			IPField:          "host_log_rendezvous_ip",
			ServerNamesField: "host_log_rendezvous_server_names",
		},
	}
	fakeVault.secrets["registry/platform/network/allocation"] = map[string]any{
		"host_telemetry_scrape_cidr":       "192.0.2.0/24",
		"host_telemetry_scrape_ip":         "192.0.2.1",
		"host_log_rendezvous_cidr":         "10.0.250.128/25",
		"host_log_rendezvous_ip":           "10.0.250.138",
		"host_log_rendezvous_server_names": serverNamesRaw,
	}
	fakeVault.certs = map[string]string{"pki-root/cert/ca": "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----"}
	err := vault.GenerateTLS(a.newVaultPaths().TLSDir(), vault.Listeners{Loopback: net.ParseIP("127.0.0.1"), Publish: net.ParseIP("192.0.2.10")})
	if err != nil {
		t.Fatalf("GenerateTLS: %v", err)
	}
	return a
}

func TestBuildHostTelemetryPlaybookLogRendezvousHostIPAndValidation(t *testing.T) {
	t.Run("computes first usable host IP from CIDR with prefix longer than /24", func(t *testing.T) {
		a := newHostLogRendezvousApp(t, `["loki.example.internal"]`)
		pb, err := a.buildHostTelemetryPlaybook(context.Background())
		if err != nil {
			t.Fatalf("buildHostTelemetryPlaybook: %v", err)
		}
		got, _ := pb.extraVars["workstation_host_telemetry_log_rendezvous_host_ip"].(string)
		if got != "10.0.250.129" {
			t.Errorf("log_rendezvous_host_ip = %q, want 10.0.250.129", got)
		}
	})

	invalidCases := []struct {
		name           string
		serverNamesRaw string
	}{
		{name: "null JSON", serverNamesRaw: `null`},
		{name: "empty JSON array", serverNamesRaw: `[]`},
		{name: "empty string entry", serverNamesRaw: `[""]`},
		{name: "whitespace string entry", serverNamesRaw: `["   "]`},
	}
	for _, tc := range invalidCases {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			a := newHostLogRendezvousApp(t, tc.serverNamesRaw)
			if _, err := a.buildHostTelemetryPlaybook(context.Background()); err == nil {
				t.Errorf("buildHostTelemetryPlaybook(%s) error = nil, want validation failure", tc.name)
			}
		})
	}
}
