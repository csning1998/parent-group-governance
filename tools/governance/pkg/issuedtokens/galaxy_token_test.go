package issuedtokens

import (
	"context"
	"errors"
	"testing"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/gitlabapi"
)

type fakeGalaxyVault struct {
	value string
	err   error
}

func (f fakeGalaxyVault) ReadField(_ context.Context, _ VaultField) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.value, nil
}

type fakeGalaxyVarCall struct {
	projectPath string
	variable    gitlabapi.Variable
}

type fakeGalaxyGitLab struct {
	hasProject bool
	calls      []fakeGalaxyVarCall
}

func (f *fakeGalaxyGitLab) HasProject(_ context.Context, _ string) (bool, error) {
	return f.hasProject, nil
}

func (f *fakeGalaxyGitLab) UpsertProjectVariable(_ context.Context, projectPath string, v gitlabapi.Variable) error {
	f.calls = append(f.calls, fakeGalaxyVarCall{projectPath: projectPath, variable: v})
	return nil
}

func TestGalaxyAPITokenPublicationWritesMaskedProtectedVariable(t *testing.T) {
	gl := &fakeGalaxyGitLab{hasProject: true}
	pub := GalaxyAPITokenPublication{
		Config: GalaxyAPITokenConfig{
			Project:                  "platform-foundation",
			Vault:                    VaultField{Mount: "secret", Path: "parent-group-governance/ansible-galaxy/api-token", Field: "token"},
			GitLabProjectVariableKey: "ANSIBLE_GALAXY_API_KEY",
		},
		ProjectPath: "example-group/platform-foundation",
		Vault:       fakeGalaxyVault{value: "galaxy-secret"},
		GitLab:      gl,
	}

	if err := pub.Run(context.Background()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(gl.calls) != 1 {
		t.Fatalf("expected 1 variable write, got %d", len(gl.calls))
	}
	got := gl.calls[0]
	wantVar := gitlabapi.Variable{
		Key:       "ANSIBLE_GALAXY_API_KEY",
		Value:     "galaxy-secret",
		Masked:    true,
		Hidden:    true,
		Raw:       true,
		Protected: true,
	}
	if got.projectPath != "example-group/platform-foundation" || got.variable != wantVar {
		t.Fatalf("got %+v, want project=example-group/platform-foundation var=%+v", got, wantVar)
	}
}

func TestGalaxyAPITokenPublicationMissingProject(t *testing.T) {
	gl := &fakeGalaxyGitLab{hasProject: false}
	pub := GalaxyAPITokenPublication{
		Config: GalaxyAPITokenConfig{
			Project:                  "platform-foundation",
			Vault:                    VaultField{Mount: "secret", Path: "parent-group-governance/ansible-galaxy/api-token", Field: "token"},
			GitLabProjectVariableKey: "ANSIBLE_GALAXY_API_KEY",
		},
		ProjectPath: "example-group/platform-foundation",
		Vault:       fakeGalaxyVault{value: "galaxy-secret"},
		GitLab:      gl,
	}

	err := pub.Run(context.Background())
	if !errors.Is(err, ErrMissingProjects) {
		t.Fatalf("expected ErrMissingProjects, got %v", err)
	}
	if len(gl.calls) != 0 {
		t.Fatalf("expected 0 variable writes, got %d", len(gl.calls))
	}
}

func TestGalaxyAPITokenPublicationPropagatesVaultError(t *testing.T) {
	wantErr := errors.New("vault missing")
	gl := &fakeGalaxyGitLab{hasProject: true}
	pub := GalaxyAPITokenPublication{
		Config: GalaxyAPITokenConfig{
			Project:                  "platform-foundation",
			Vault:                    VaultField{Mount: "secret", Path: "parent-group-governance/ansible-galaxy/api-token", Field: "token"},
			GitLabProjectVariableKey: "ANSIBLE_GALAXY_API_KEY",
		},
		ProjectPath: "example-group/platform-foundation",
		Vault:       fakeGalaxyVault{err: wantErr},
		GitLab:      gl,
	}

	err := pub.Run(context.Background())
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
	if len(gl.calls) != 0 {
		t.Fatalf("expected 0 variable writes, got %d", len(gl.calls))
	}
}

func TestGalaxyAPITokenPublicationValidationErrors(t *testing.T) {
	cases := []GalaxyAPITokenPublication{
		{},
		{Config: GalaxyAPITokenConfig{Project: "p", GitLabProjectVariableKey: "K"}},
		{Config: GalaxyAPITokenConfig{Project: "p", GitLabProjectVariableKey: "K", Vault: VaultField{Mount: "m", Path: "p", Field: "f"}}},
	}
	for i, tc := range cases {
		if err := tc.Run(context.Background()); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
}
