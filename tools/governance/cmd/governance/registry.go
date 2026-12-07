package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/spf13/cobra"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/ui"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/vaultclient"
)

const (
	collectionRegistryMount  = "registry"
	collectionRegistryPrefix = "platform/collections/"
)

var (
	// Enforces prefix-free SemVer 2.0.0 so collection tags match ADR-138 without leading "v".
	semverPattern    = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)
	sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type collectionRegistryWriter interface {
	WriteCollectionCAS(ctx context.Context, mount, path string, cas int, data map[string]any) error
}

type vaultCollectionWriter struct {
	client *vaultapi.Client
}

func (w vaultCollectionWriter) WriteCollectionCAS(ctx context.Context, mount, path string, cas int, data map[string]any) error {
	if _, err := w.client.KVv2(mount).Put(ctx, path, data, vaultapi.WithCheckAndSet(cas)); err != nil {
		return fmt.Errorf("write %s/%s: %w", mount, path, err)
	}
	return nil
}

type collectionRecordRequest struct {
	Version string
	SHA256  string
}

func validateCollectionRecord(req collectionRecordRequest) error {
	if !semverPattern.MatchString(req.Version) {
		return fmt.Errorf("invalid SemVer %q: must be prefix-free X.Y.Z", req.Version)
	}
	if !sha256HexPattern.MatchString(req.SHA256) {
		return fmt.Errorf("invalid sha256 %q: must be 64 lowercase hex characters", req.SHA256)
	}
	return nil
}

func recordCollectionSHA256(ctx context.Context, writer collectionRegistryWriter, req collectionRecordRequest) error {
	if err := validateCollectionRecord(req); err != nil {
		return err
	}
	if writer == nil {
		return errors.New("collection registry writer is nil")
	}
	payload := map[string]any{
		"version": req.Version,
		"sha256":  req.SHA256,
	}
	return writer.WriteCollectionCAS(ctx, collectionRegistryMount, collectionRegistryPrefix+req.Version, 0, payload)
}

func (a *app) newAdministratorRegistryWriter() (vaultCollectionWriter, error) {
	cfg, err := a.buildProxyConfig(accessAdministrator)
	if err != nil {
		return vaultCollectionWriter{}, err
	}
	client, err := vaultclient.NewClient(cfg)
	if err != nil {
		return vaultCollectionWriter{}, err
	}
	return vaultCollectionWriter{client: client}, nil
}

func (a *app) recordCollection(ctx context.Context, req collectionRecordRequest) error {
	if err := validateCollectionRecord(req); err != nil {
		return err
	}
	writer, err := a.newAdministratorRegistryWriter()
	if err != nil {
		return err
	}
	if err := recordCollectionSHA256(ctx, writer, req); err != nil {
		return err
	}
	a.out.Print(ui.OK, fmt.Sprintf("Recorded collection %s (%s) at %s/%s%s.", req.Version, req.SHA256, collectionRegistryMount, collectionRegistryPrefix, req.Version))
	return nil
}

func (a *app) recordCollectionInteractive(ctx context.Context) error {
	version := strings.TrimSpace(a.out.PromptInput(a.in, "Collection SemVer (e.g. 1.0.0):", ""))
	sha256Hex := strings.TrimSpace(a.out.PromptInput(a.in, "Collection tarball SHA256 (64 lowercase hex):", ""))
	return a.recordCollection(ctx, collectionRecordRequest{
		Version: version,
		SHA256:  sha256Hex,
	})
}

func (a *app) newRegistryCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "registry",
		Short: "Bastion Vault registry operations",
	}

	var req collectionRecordRequest
	recordCmd := &cobra.Command{
		Use:   "record-collection",
		Short: "Record a published Ansible collection SemVer and SHA256 into Bastion registry",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.recordCollection(cmd.Context(), req)
		},
	}
	recordCmd.Flags().StringVar(&req.Version, "version", "", "Prefix-free SemVer of the published collection")
	recordCmd.Flags().StringVar(&req.SHA256, "sha256", "", "64-character lowercase hex SHA256 of the collection tarball")
	cmd.AddCommand(recordCmd)

	return cmd
}
