package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/ui"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/stateaudit"
)

const labelStateAudit = "[Terraform] Audit State Secrets"

func TestBuildMenuOptionsOffersStateAudit(t *testing.T) {
	a := &app{out: ui.New(io.Discard, io.Discard)}
	options := a.buildTerraformMenuOptions()
	index := slices.IndexFunc(options, func(o menuOption) bool { return o.label == labelStateAudit })
	if index < 0 || options[index].run == nil || index == len(options)-1 {
		t.Errorf("menu offers %q at %d, want an action before Back", labelStateAudit, index)
	}
}

func TestNewStateAuditCmd(t *testing.T) {
	a := &app{root: t.TempDir(), out: ui.New(io.Discard, io.Discard)}
	cmd := a.newStateAuditCmd()
	flag := cmd.Flags().Lookup("history")
	if cmd.Name() != "state-audit" || flag == nil {
		t.Fatalf("command %q, flag %v, want state-audit with --history", cmd.Name(), flag)
	}

	t.Setenv("TF_HTTP_USERNAME", "")
	t.Setenv("TF_HTTP_PASSWORD", "")
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(nil)
	err := cmd.Execute()
	if !errors.Is(err, stateaudit.ErrCredentialsMissing) {
		t.Errorf("Execute error = %v, want ErrCredentialsMissing", err)
	}
}

// TestRunStateAuditMenu covers the menu entry. The menu entry scans the history as the acceptance of a merge request.
func TestRunStateAuditMenu(t *testing.T) {
	a := &app{root: t.TempDir(), out: ui.New(io.Discard, io.Discard)}
	t.Setenv("TF_HTTP_USERNAME", "")
	t.Setenv("TF_HTTP_PASSWORD", "")
	err := a.runStateAuditMenu(context.Background())
	if !errors.Is(err, stateaudit.ErrCredentialsMissing) {
		t.Errorf("runStateAuditMenu error = %v, want ErrCredentialsMissing", err)
	}
}

func TestStartStateAuditProgressCallback(t *testing.T) {
	a := &app{stderr: io.Discard}
	bar, onProgress := a.startStateAuditProgress()
	onProgress(stateaudit.ProgressEvent{
		LayerIndex:  1,
		TotalLayers: 2,
		LayerName:   "foundation-vault-bastion",
		Version:     "current",
	})
	onProgress(stateaudit.ProgressEvent{
		LayerIndex:  1,
		TotalLayers: 2,
		LayerName:   "foundation-vault-bastion",
		Version:     "serial-2",
	})
	onProgress(stateaudit.ProgressEvent{
		LayerIndex:  1,
		TotalLayers: 2,
		LayerName:   "foundation-vault-bastion",
		Version:     "current",
		Done:        true,
	})
	bar.Finish()
}

func TestBindStateAuditProgressClearsLineOnFinalLayerDone(t *testing.T) {
	var buf bytes.Buffer
	bar := ui.NewProgressBar(&buf, true)
	defer bar.Finish()

	onProgress := bindStateAuditProgress(bar)
	onProgress(stateaudit.ProgressEvent{
		LayerIndex:  1,
		TotalLayers: 2,
		LayerName:   "layer-1",
		Version:     "current",
		Done:        true,
	})
	if strings.HasSuffix(buf.String(), "\r\033[2K") {
		t.Fatalf("progress bar cleared early after non-final layer: %q", buf.String())
	}

	onProgress(stateaudit.ProgressEvent{
		LayerIndex:  2,
		TotalLayers: 2,
		LayerName:   "layer-2",
		Version:     "current",
		Done:        true,
	})
	if !strings.HasSuffix(buf.String(), "\r\033[2K") {
		t.Errorf("progress bar did not clear line on final layer done: %q", buf.String())
	}
}
