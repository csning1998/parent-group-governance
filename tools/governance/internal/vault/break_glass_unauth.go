package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DefaultBastionContainer names the rootless Podman container running Bastion Vault.
const DefaultBastionContainer = "parent-group-governance-vault-bastion"

const unauthGenerateRootLine = `enable_unauthenticated_access = ["generate-root"]`

// BreakGlassUnauthOptions configures temporary unauthenticated generate-root access with SIGHUP reloads and audit logging.
type BreakGlassUnauthOptions struct {
	ConfigPath  string
	Container   string
	Reload      func(ctx context.Context, container string) error
	AuditLog    func(ctx context.Context, message string) error
	Generate    func(ctx context.Context) error
	ReloadDelay time.Duration
}

// RunBreakGlassUnauth temporarily enables unauthenticated generate-root in vault.hcl, reloads Vault, invokes Generate, and restores vault.hcl.
func RunBreakGlassUnauth(ctx context.Context, opts BreakGlassUnauthOptions) (retErr error) {
	opts, err := normalizeBreakGlassUnauthOptions(opts)
	if err != nil {
		return err
	}
	info, err := os.Stat(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("vault: stat %s: %w", opts.ConfigPath, err)
	}
	original, err := os.ReadFile(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("vault: read %s: %w", opts.ConfigPath, err)
	}
	if strings.Contains(string(original), "enable_unauthenticated_access") {
		return fmt.Errorf("vault: %s already contains enable_unauthenticated_access; restore clean config first", opts.ConfigPath)
	}
	if err := opts.AuditLog(ctx, "emergency unauthenticated generate-root enabled"); err != nil {
		return fmt.Errorf("vault: write break-glass audit log: %w", err)
	}
	updated := withUnauthGenerateRoot(string(original))
	if err := os.WriteFile(opts.ConfigPath, []byte(updated), info.Mode().Perm()); err != nil {
		return fmt.Errorf("vault: write %s: %w", opts.ConfigPath, err)
	}

	defer func() {
		cleanupCtx := context.WithoutCancel(ctx)
		restoreErr := os.WriteFile(opts.ConfigPath, original, info.Mode().Perm())
		var reloadErr error
		if restoreErr == nil {
			reloadErr = opts.Reload(cleanupCtx, opts.Container)
		}
		auditMsg := "emergency unauthenticated generate-root disabled"
		if restoreErr != nil || reloadErr != nil {
			auditMsg = "emergency unauthenticated generate-root disable failed"
		}
		auditErr := opts.AuditLog(cleanupCtx, auditMsg)
		retErr = errors.Join(retErr, restoreErr, reloadErr, auditErr)
	}()

	if err := opts.Reload(ctx, opts.Container); err != nil {
		return fmt.Errorf("vault: reload %s: %w", opts.Container, err)
	}
	if err := waitReloadDelay(ctx, opts.ReloadDelay); err != nil {
		return err
	}
	return opts.Generate(ctx)
}

func normalizeBreakGlassUnauthOptions(opts BreakGlassUnauthOptions) (BreakGlassUnauthOptions, error) {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		return opts, errors.New("vault: empty ConfigPath for break-glass-unauth")
	}
	if opts.Generate == nil {
		return opts, errors.New("vault: nil Generate callback for break-glass-unauth")
	}
	if strings.TrimSpace(opts.Container) == "" {
		opts.Container = DefaultBastionContainer
	}
	if opts.Reload == nil {
		opts.Reload = reloadContainerSIGHUP
	}
	if opts.AuditLog == nil {
		opts.AuditLog = writeBreakGlassJournal
	}
	return opts, nil
}

func withUnauthGenerateRoot(raw string) string {
	if strings.Contains(raw, unauthGenerateRootLine) {
		return raw
	}
	sep := "\n"
	if strings.HasSuffix(raw, "\n") {
		sep = ""
	}
	return raw + sep + unauthGenerateRootLine + "\n"
}

func waitReloadDelay(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func reloadContainerSIGHUP(ctx context.Context, container string) error {
	out, err := exec.CommandContext(ctx, "podman", "kill", "--signal", "HUP", container).CombinedOutput()
	if err != nil {
		return fmt.Errorf("podman kill --signal HUP %s: %w (%s)", container, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeBreakGlassJournal(ctx context.Context, message string) error {
	out, err := exec.CommandContext(ctx, "logger", "--priority", "auth.alert", "--tag", "governance-break-glass", message).CombinedOutput()
	if err != nil {
		return fmt.Errorf("logger auth.alert: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
