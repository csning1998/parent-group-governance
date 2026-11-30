package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const sampleVaultHCL = `ui = true

storage "raft" {
  node_id = "node1"
}
`

func TestPathsConfigFile(t *testing.T) {
	got := NewPaths("/repo", "/home").ConfigFile()
	want := "/repo/vault/vault.hcl"
	if got != want {
		t.Errorf("ConfigFile() = %q, want %q", got, want)
	}
}

func TestRunBreakGlassUnauthEnablesReloadsAndRestores(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "vault.hcl")
	if err := os.WriteFile(cfgPath, []byte(sampleVaultHCL), 0o644); err != nil {
		t.Fatal(err)
	}

	var events []string
	var duringGenerate string
	err := RunBreakGlassUnauth(context.Background(), BreakGlassUnauthOptions{
		ConfigPath: cfgPath,
		Container:  "test-vault",
		AuditLog: func(_ context.Context, msg string) error {
			events = append(events, "audit:"+msg)
			return nil
		},
		Reload: func(_ context.Context, container string) error {
			events = append(events, "reload:"+container)
			return nil
		},
		Generate: func(_ context.Context) error {
			raw, readErr := os.ReadFile(cfgPath)
			if readErr != nil {
				return readErr
			}
			duringGenerate = string(raw)
			events = append(events, "generate")
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RunBreakGlassUnauth: %v", err)
	}
	if !strings.Contains(duringGenerate, `enable_unauthenticated_access = ["generate-root"]`) {
		t.Errorf("vault.hcl during Generate = %q, want enable_unauthenticated_access = [\"generate-root\"]", duringGenerate)
	}
	restored, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != sampleVaultHCL {
		t.Errorf("restored vault.hcl = %q, want %q", string(restored), sampleVaultHCL)
	}
	if len(events) != 5 || events[1] != "reload:test-vault" || events[2] != "generate" || events[3] != "reload:test-vault" {
		t.Errorf("events = %v, want [audit:open reload:test-vault generate reload:test-vault audit:close]", events)
	}
}

func TestRunBreakGlassUnauthRestoresOnErrorAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cancelCtx bool
		genErr    error
	}{
		{name: "generate failure", genErr: errors.New("generate failed")},
		{name: "cancelled context", cancelCtx: true, genErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBreakGlassUnauthRestores(t, tc.cancelCtx, tc.genErr)
		})
	}
}

func assertBreakGlassUnauthRestores(t *testing.T, cancelCtx bool, genErr error) {
	t.Helper()
	cfgPath := writeSampleVaultHCL(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reloads := 0
	audits := 0
	err := RunBreakGlassUnauth(ctx, BreakGlassUnauthOptions{
		ConfigPath: cfgPath,
		Container:  "test-vault",
		AuditLog:   countNonCanceledCall(&audits),
		Reload:     countNonCanceledCall(&reloads),
		Generate: func(_ context.Context) error {
			if cancelCtx {
				cancel()
			}
			return genErr
		},
	})
	if !errors.Is(err, genErr) {
		t.Fatalf("RunBreakGlassUnauth error = %v, want %v", err, genErr)
	}
	restored, readErr := os.ReadFile(cfgPath)
	if readErr != nil || string(restored) != sampleVaultHCL {
		t.Errorf("restored vault.hcl = %q (%v), want %q", string(restored), readErr, sampleVaultHCL)
	}
	if reloads != 2 || audits != 2 {
		t.Errorf("reloads=%d audits=%d, want 2 and 2", reloads, audits)
	}
}

func writeSampleVaultHCL(t *testing.T) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "vault.hcl")
	if err := os.WriteFile(cfgPath, []byte(sampleVaultHCL), 0o644); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func countNonCanceledCall(counter *int) func(context.Context, string) error {
	return func(ctx context.Context, _ string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		*counter++
		return nil
	}
}

func TestRunBreakGlassUnauthFailsClosedOnAuditLogFailure(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "vault.hcl")
	if err := os.WriteFile(cfgPath, []byte(sampleVaultHCL), 0o644); err != nil {
		t.Fatal(err)
	}
	auditErr := errors.New("journald unavailable")
	var called []string
	err := RunBreakGlassUnauth(context.Background(), BreakGlassUnauthOptions{
		ConfigPath: cfgPath,
		AuditLog:   func(context.Context, string) error { return auditErr },
		Reload:     func(context.Context, string) error { called = append(called, "reload"); return nil },
		Generate:   func(context.Context) error { called = append(called, "generate"); return nil },
	})
	if !errors.Is(err, auditErr) {
		t.Fatalf("RunBreakGlassUnauth error = %v, want %v", err, auditErr)
	}
	if slices.Contains(called, "reload") || slices.Contains(called, "generate") {
		t.Errorf("called = %v, want no reload or generate when audit log fails", called)
	}
	got, readErr := os.ReadFile(cfgPath)
	if readErr != nil || string(got) != sampleVaultHCL {
		t.Errorf("vault.hcl = %q (%v), want untouched", string(got), readErr)
	}
}

func TestRunBreakGlassUnauthSkipsReloadAndLogsFailureWhenRestoreFails(t *testing.T) {
	cfgPath := writeSampleVaultHCL(t)

	reloads := 0
	var audits []string
	err := RunBreakGlassUnauth(context.Background(), BreakGlassUnauthOptions{
		ConfigPath: cfgPath,
		Container:  "test-vault",
		AuditLog: func(_ context.Context, msg string) error {
			audits = append(audits, msg)
			return nil
		},
		Reload: func(_ context.Context, _ string) error {
			reloads++
			return nil
		},
		Generate: func(_ context.Context) error {
			// Replace the file with a directory so os.WriteFile fails even as root in CI containers.
			if err := os.Remove(cfgPath); err != nil {
				return err
			}
			return os.Mkdir(cfgPath, 0o755)
		},
	})
	if err == nil {
		t.Fatal("RunBreakGlassUnauth error = nil, want restore error")
	}
	if reloads != 1 {
		t.Errorf("reloads = %d, want 1 (skip cleanup reload when restore fails)", reloads)
	}
	if len(audits) != 2 || audits[1] != "emergency unauthenticated generate-root disable failed" {
		t.Errorf("audits = %q, want second entry \"emergency unauthenticated generate-root disable failed\"", audits)
	}
}

func TestRunBreakGlassUnauthLogsFailureWhenCleanupReloadFails(t *testing.T) {
	cfgPath := writeSampleVaultHCL(t)
	reloads := 0
	var audits []string
	err := RunBreakGlassUnauth(context.Background(), BreakGlassUnauthOptions{
		ConfigPath: cfgPath,
		Container:  "test-vault",
		AuditLog: func(_ context.Context, msg string) error {
			audits = append(audits, msg)
			return nil
		},
		Reload: func(_ context.Context, _ string) error {
			reloads++
			if reloads == 2 {
				return errors.New("reload failed")
			}
			return nil
		},
		Generate: func(_ context.Context) error { return nil },
	})
	if err == nil {
		t.Fatal("RunBreakGlassUnauth error = nil, want reload error")
	}
	if len(audits) != 2 || audits[1] != "emergency unauthenticated generate-root disable failed" {
		t.Errorf("audits = %q, want second entry \"emergency unauthenticated generate-root disable failed\"", audits)
	}
}

func TestRunBreakGlassUnauthRejectsExistingUnauthenticatedAccess(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "vault.hcl")
	dirty := sampleVaultHCL + "enable_unauthenticated_access = [\"generate-root\"]\n"
	if err := os.WriteFile(cfgPath, []byte(dirty), 0o644); err != nil {
		t.Fatal(err)
	}
	var called []string
	err := RunBreakGlassUnauth(context.Background(), BreakGlassUnauthOptions{
		ConfigPath: cfgPath,
		AuditLog:   func(context.Context, string) error { called = append(called, "audit"); return nil },
		Reload:     func(context.Context, string) error { called = append(called, "reload"); return nil },
		Generate:   func(context.Context) error { called = append(called, "generate"); return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "already contains enable_unauthenticated_access") {
		t.Fatalf("RunBreakGlassUnauth error = %v, want \"already contains enable_unauthenticated_access\"", err)
	}
	if len(called) != 0 {
		t.Errorf("called = %v, want no callbacks when config already contains enable_unauthenticated_access", called)
	}
	got, readErr := os.ReadFile(cfgPath)
	if readErr != nil || string(got) != dirty {
		t.Errorf("vault.hcl = %q (%v), want untouched", string(got), readErr)
	}
}
