package main

import (
	"cmp"
	"context"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/ui"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/stateaudit"
)

func (a *app) newStateAuditCmd() *cobra.Command {
	cmd := a.newAuditCommand()
	cmd.Hidden = true
	return cmd
}

func (a *app) newTerraformCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "terraform", Short: "Terraform governance and state operations"}
	auditCmd := a.newAuditCommand()
	auditCmd.Use = "audit-state"
	auditCmd.Aliases = []string{"audit", "state-audit"}
	cmd.AddCommand(auditCmd)
	return cmd
}

func (a *app) newAuditCommand() *cobra.Command {
	var bar *ui.ProgressBar
	cmd := stateaudit.NewCommand(func(opts stateaudit.Options) (stateaudit.Config, error) {
		cfg, err := a.resolveStateAuditConfig(opts)
		if err != nil {
			return stateaudit.Config{}, err
		}
		var onProgress func(stateaudit.ProgressEvent)
		bar, onProgress = a.startStateAuditProgress()
		cfg.OnProgress = onProgress
		return cfg, nil
	})
	origRunE := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		defer func() {
			if bar != nil {
				bar.Finish()
			}
		}()
		return origRunE(c, args)
	}
	return cmd
}

func (a *app) startStateAuditProgress() (*ui.ProgressBar, func(stateaudit.ProgressEvent)) {
	bar := a.newProgressBar()
	return bar, bindStateAuditProgress(bar)
}

func bindStateAuditProgress(bar *ui.ProgressBar) func(stateaudit.ProgressEvent) {
	return func(ev stateaudit.ProgressEvent) {
		completed := max(ev.LayerIndex-1, 0)
		if ev.Done {
			completed = ev.LayerIndex
		}
		bar.Update(completed, ev.TotalLayers, ev.LayerName+"@"+ev.Version)
		if ev.Done && ev.LayerIndex >= ev.TotalLayers {
			bar.Finish()
		}
	}
}

// resolveStateAuditConfig audits the terraform directory of this repository unless opts names another one.
func (a *app) resolveStateAuditConfig(opts stateaudit.Options) (stateaudit.Config, error) {
	dir := cmp.Or(opts.TerraformDir, filepath.Join(a.root, "terraform"))
	return stateaudit.BuildConfigFromEnv(dir, os.Getenv, opts.History)
}

// runStateAuditMenu scans every historical version to match merge request acceptance checks.
func (a *app) runStateAuditMenu(ctx context.Context) error {
	cfg, err := a.resolveStateAuditConfig(stateaudit.Options{History: true})
	if err != nil {
		return err
	}
	bar, onProgress := a.startStateAuditProgress()
	defer bar.Finish()
	cfg.OnProgress = onProgress
	return stateaudit.AuditAndReport(ctx, cfg, os.Stdout)
}
