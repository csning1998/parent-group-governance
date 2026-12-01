package issuedtokens

import (
	"context"
	"errors"
	"fmt"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/gitlabapi"
)

// GalaxyAPITokenPublication syncs the Ansible Galaxy API token from Vault to a GitLab project CI variable.
type GalaxyAPITokenPublication struct {
	Config      GalaxyAPITokenConfig
	ProjectPath string
	Vault       SecretReader
	GitLab      ProjectVariableWriter
}

// Run verifies the target project, reads the token from Vault, and upserts the masked/protected CI variable.
func (p GalaxyAPITokenPublication) Run(ctx context.Context) error {
	if err := p.validate(); err != nil {
		return err
	}
	found, err := p.GitLab.HasProject(ctx, p.ProjectPath)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: %s", ErrMissingProjects, p.ProjectPath)
	}
	token, err := p.Vault.ReadField(ctx, p.Config.Vault)
	if err != nil {
		return err
	}
	variable := gitlabapi.Variable{
		Key:       p.Config.GitLabProjectVariableKey,
		Value:     token,
		Masked:    true,
		Hidden:    true,
		Raw:       true,
		Protected: true,
	}
	if err := p.GitLab.UpsertProjectVariable(ctx, p.ProjectPath, variable); err != nil {
		return fmt.Errorf("issuedtokens: write %s into %s: %w", variable.Key, p.ProjectPath, err)
	}
	return nil
}

func (p GalaxyAPITokenPublication) validate() error {
	if p.Config.Project == "" || p.Config.GitLabProjectVariableKey == "" {
		return errors.New("issuedtokens: galaxy_api_token requires project and gitlab_project_variable_key")
	}
	if p.Config.Vault.Mount == "" || p.Config.Vault.Path == "" || p.Config.Vault.Field == "" {
		return errors.New("issuedtokens: galaxy_api_token requires vault mount, path, and field")
	}
	if p.ProjectPath == "" || p.Vault == nil || p.GitLab == nil {
		return errors.New("issuedtokens: galaxy_api_token publication requires project path, Vault reader, and GitLab client")
	}
	return nil
}
