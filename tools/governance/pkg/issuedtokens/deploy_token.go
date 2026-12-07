package issuedtokens

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/gitlabapi"
)

// ProjectDeployTokenClient checks a project and manages project deploy tokens on GitLab.
type ProjectDeployTokenClient interface {
	HasProject(ctx context.Context, projectPath string) (bool, error)
	ListProjectDeployTokens(ctx context.Context, projectPath string) ([]gitlabapi.ProjectDeployToken, error)
	CreateProjectDeployToken(ctx context.Context, projectPath string, req gitlabapi.ProjectDeployTokenRequest) (gitlabapi.ProjectDeployToken, error)
}

// SecretMapStore reads and writes multi-field KV v2 documents.
type SecretMapStore interface {
	ReadMap(ctx context.Context, loc VaultLocation) (map[string]string, bool, error)
	WriteMap(ctx context.Context, loc VaultLocation, data map[string]any) error
}

// ProjectDeployTokenIssuance provisions a project deploy token when absent and stores username/token in Vault.
type ProjectDeployTokenIssuance struct {
	Config      ProjectDeployTokenConfig
	ProjectPath string
	GitLab      ProjectDeployTokenClient
	Vault       SecretMapStore
}

// Run ensures an active deploy token matching Config exists on GitLab and is persisted in Vault.
func (p ProjectDeployTokenIssuance) Run(ctx context.Context) (bool, error) {
	if err := p.validate(); err != nil {
		return false, err
	}
	found, err := p.GitLab.HasProject(ctx, p.ProjectPath)
	if err != nil {
		return false, err
	}
	if !found {
		return false, fmt.Errorf("%w: %s", ErrMissingProjects, p.ProjectPath)
	}
	username, stored, err := p.storedUsername(ctx)
	if err != nil {
		return false, err
	}
	if stored {
		active, err := p.hasActiveDeployToken(ctx, username)
		if err != nil {
			return false, err
		}
		if active {
			return false, nil
		}
	}
	created, err := p.GitLab.CreateProjectDeployToken(ctx, p.ProjectPath, gitlabapi.ProjectDeployTokenRequest{
		Name:   p.Config.TokenName,
		Scopes: p.Config.Scopes,
	})
	if err != nil {
		return false, err
	}
	payload := map[string]any{
		"username": created.Username,
		"token":    created.Token,
	}
	if err := p.Vault.WriteMap(ctx, p.Config.Vault, payload); err != nil {
		return false, err
	}
	return true, nil
}

func (p ProjectDeployTokenIssuance) validate() error {
	if p.Config.Project == "" || p.Config.TokenName == "" || len(p.Config.Scopes) == 0 {
		return errors.New("issuedtokens: deploy token configuration requires project, token_name, and scopes")
	}
	if p.Config.Vault.Mount == "" || p.Config.Vault.Path == "" {
		return errors.New("issuedtokens: deploy token configuration requires vault mount and path")
	}
	if p.ProjectPath == "" || p.GitLab == nil || p.Vault == nil {
		return errors.New("issuedtokens: deploy token issuance requires project path, GitLab client, and Vault store")
	}
	return nil
}

func (p ProjectDeployTokenIssuance) hasActiveDeployToken(ctx context.Context, username string) (bool, error) {
	tokens, err := p.GitLab.ListProjectDeployTokens(ctx, p.ProjectPath)
	if err != nil {
		return false, err
	}
	for _, tok := range tokens {
		if tok.Name == p.Config.TokenName && tok.Username == username && !tok.Revoked && !tok.Expired && hasAllScopes(tok.Scopes, p.Config.Scopes) {
			return true, nil
		}
	}
	return false, nil
}

func hasAllScopes(have, want []string) bool {
	for _, scope := range want {
		if !slices.Contains(have, scope) {
			return false
		}
	}
	return true
}

func (p ProjectDeployTokenIssuance) storedUsername(ctx context.Context) (string, bool, error) {
	data, found, err := p.Vault.ReadMap(ctx, p.Config.Vault)
	if err != nil {
		return "", false, err
	}
	if !found || data["username"] == "" || data["token"] == "" {
		return "", false, nil
	}
	return data["username"], true, nil
}
