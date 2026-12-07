package stateaudit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// IgnoreFileName is the ignore file below the Terraform directory.
const IgnoreFileName = ".tfstate-audit-ignore.yaml"

// ErrCredentialsMissing reports empty TF_HTTP_USERNAME or TF_HTTP_PASSWORD.
var ErrCredentialsMissing = errors.New("stateaudit: TF_HTTP_USERNAME and TF_HTTP_PASSWORD are empty, export the state backend credentials first")

// ErrRevealRefused reports --reveal outside an interactive terminal to prevent secret output to logs, pipes, or files.
var ErrRevealRefused = errors.New("stateaudit: --reveal prints values to an interactive terminal alone, outside CI")

// ProgressEvent reports per-layer and per-version progress during AuditStates.
type ProgressEvent struct {
	LayerIndex  int
	TotalLayers int
	LayerName   string
	Version     string
	Done        bool
}

// Config contains the inputs of one audit.
type Config struct {
	Layers     []Layer
	Source     StateSource
	Detector   ValueDetector
	Ignores    []Ignore
	History    bool
	Reveal     bool
	OnProgress func(ProgressEvent)
}

// Options configures target selection for a state audit.
type Options struct {
	History bool
	// TerraformDir is the terraform directory of the audited repository. An empty TerraformDir selects the caller default.
	TerraformDir string
}

// AuditStates scans the current state of every layer. Historical versions are also scanned when cfg.History is true.
func AuditStates(ctx context.Context, cfg Config) (Report, error) {
	var report Report
	var findings []Finding
	totalLayers := len(cfg.Layers)
	for i, layer := range cfg.Layers {
		layerIndex := i + 1
		emitProgress(cfg.OnProgress, ProgressEvent{
			LayerIndex:  layerIndex,
			TotalLayers: totalLayers,
			LayerName:   layer.Name,
			Version:     "current",
		})
		found, scanned, err := auditLayerState(ctx, cfg, layer, layerIndex, totalLayers)
		if errors.Is(err, ErrStateMissing) {
			emitProgress(cfg.OnProgress, ProgressEvent{
				LayerIndex:  layerIndex,
				TotalLayers: totalLayers,
				LayerName:   layer.Name,
				Version:     "current",
				Done:        true,
			})
			continue
		}
		if err != nil {
			return Report{}, fmt.Errorf("stateaudit: layer %s: %w", layer.Name, err)
		}
		emitProgress(cfg.OnProgress, ProgressEvent{
			LayerIndex:  layerIndex,
			TotalLayers: totalLayers,
			LayerName:   layer.Name,
			Version:     "current",
			Done:        true,
		})
		findings = append(findings, found...)
		report.Scanned = append(report.Scanned, scanned...)
	}
	report.Findings, report.UnusedIgnores = ApplyIgnores(findings, cfg.Ignores)
	return report, nil
}

func emitProgress(fn func(ProgressEvent), ev ProgressEvent) {
	if fn != nil {
		fn(ev)
	}
}

// BuildConfigFromEnv constructs an audit Config for terraformDir using TF_HTTP credentials and GITLAB_TERRAFORM_STATE_BASE from getenv.
func BuildConfigFromEnv(terraformDir string, getenv func(string) string, history bool) (Config, error) {
	username, password := getenv("TF_HTTP_USERNAME"), getenv("TF_HTTP_PASSWORD")
	if username == "" || password == "" {
		return Config{}, ErrCredentialsMissing
	}
	layers, err := DiscoverLayers(filepath.Join(terraformDir, "layers"), getenv("GITLAB_TERRAFORM_STATE_BASE"))
	if err != nil {
		return Config{}, err
	}
	ignores, err := LoadIgnores(filepath.Join(terraformDir, IgnoreFileName))
	if err != nil {
		return Config{}, err
	}
	detector, err := NewGitleaksDetector()
	if err != nil {
		return Config{}, err
	}
	return Config{
		Layers:   layers,
		Source:   HTTPSource{Client: &http.Client{Timeout: 30 * time.Second}, Username: username, Password: password},
		Detector: detector,
		Ignores:  ignores,
		History:  history,
	}, nil
}

// NewCommand returns the subcommand state-audit.
func NewCommand(resolve func(opts Options) (Config, error)) *cobra.Command {
	var opts Options
	var reveal bool
	cmd := &cobra.Command{
		Use:   "state-audit",
		Short: "Report every location of a Terraform state which contains a confidential value",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if reveal {
				if err := checkRevealOutput(cmd.OutOrStdout(), os.Getenv); err != nil {
					return err
				}
			}
			cfg, err := resolve(opts)
			if err != nil {
				return err
			}
			cfg.Reveal = reveal
			return AuditAndReport(cmd.Context(), cfg, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&opts.History, "history", false, "also scan every historical state version stored by the backend")
	cmd.Flags().StringVar(&opts.TerraformDir, "terraform-dir", "", "audit the layers and the ignore file below this terraform directory of another repository")
	cmd.Flags().BoolVar(&reveal, "reveal", false, "print each value below its location, on an interactive terminal outside CI alone")
	return cmd
}

// AuditAndReport writes the audit report for cfg to w. Any finding or unused ignore returns ErrFindings.
func AuditAndReport(ctx context.Context, cfg Config, w io.Writer) error {
	report, err := AuditStates(ctx, cfg)
	if err != nil {
		return err
	}
	err = WriteReport(w, report)
	if err != nil {
		return err
	}
	if len(report.Findings) > 0 || len(report.UnusedIgnores) > 0 {
		return ErrFindings
	}
	return nil
}

func auditLayerState(ctx context.Context, cfg Config, layer Layer, layerIndex, totalLayers int) ([]Finding, []string, error) {
	current, err := cfg.Source.FetchCurrent(ctx, layer.Address)
	if err != nil {
		return nil, nil, err
	}
	findings, err := scanState(layer.Name, "current", current, cfg.Detector, cfg.Reveal)
	if err != nil {
		return nil, nil, err
	}
	scanned := []string{layer.Name + "@current"}
	if !cfg.History {
		return findings, scanned, nil
	}

	state, err := parseState(current)
	if err != nil {
		return nil, nil, err
	}
	for serial := state.Serial - 1; serial >= 1; serial-- {
		version := "serial-" + strconv.Itoa(serial)
		emitProgress(cfg.OnProgress, ProgressEvent{
			LayerIndex:  layerIndex,
			TotalLayers: totalLayers,
			LayerName:   layer.Name,
			Version:     version,
		})
		document, err := cfg.Source.FetchVersion(ctx, layer.Address, serial)
		if errors.Is(err, ErrVersionMissing) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		found, err := scanState(layer.Name, version, document, cfg.Detector, cfg.Reveal)
		if err != nil {
			return nil, nil, err
		}
		findings = append(findings, found...)
		scanned = append(scanned, layer.Name+"@"+version)
	}
	return findings, scanned, nil
}

// checkRevealOutput allows --reveal only on a non CI interactive terminal.
func checkRevealOutput(w io.Writer, getenv func(string) string) error {
	if getenv("CI") != "" {
		return ErrRevealRefused
	}
	file, ok := w.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return ErrRevealRefused
	}
	return nil
}
