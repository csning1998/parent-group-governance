package issuedtokens

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/gitlabapi"
)

type fakeDeployTokenGitLab struct {
	hasProject bool
	tokens     []gitlabapi.ProjectDeployToken
	created    gitlabapi.ProjectDeployToken
	createCall int
}

func (f *fakeDeployTokenGitLab) HasProject(_ context.Context, _ string) (bool, error) {
	return f.hasProject, nil
}

func (f *fakeDeployTokenGitLab) ListProjectDeployTokens(_ context.Context, _ string) ([]gitlabapi.ProjectDeployToken, error) {
	return f.tokens, nil
}

func (f *fakeDeployTokenGitLab) CreateProjectDeployToken(_ context.Context, _ string, _ gitlabapi.ProjectDeployTokenRequest) (gitlabapi.ProjectDeployToken, error) {
	f.createCall++
	return f.created, nil
}

type fakeSecretMapStore struct {
	data       map[string]string
	found      bool
	writeCalls int
	written    map[string]any
}

func (f *fakeSecretMapStore) ReadMap(_ context.Context, _ VaultLocation) (map[string]string, bool, error) {
	return f.data, f.found, nil
}

func (f *fakeSecretMapStore) WriteMap(_ context.Context, _ VaultLocation, data map[string]any) error {
	f.writeCalls++
	f.written = data
	return nil
}

func TestProjectDeployTokenIssuanceCreatesAndStores(t *testing.T) {
	gl := &fakeDeployTokenGitLab{
		hasProject: true,
		created: gitlabapi.ProjectDeployToken{
			Name:     "platform-foundation-package-reader",
			Username: "gitlab+deploy-token-9",
			Token:    "gldt-new",
			Scopes:   []string{"read_package_registry"},
		},
	}
	vault := &fakeSecretMapStore{}
	issuance := ProjectDeployTokenIssuance{
		Config: ProjectDeployTokenConfig{
			Project:   "platform-foundation",
			TokenName: "platform-foundation-package-reader",
			Scopes:    []string{"read_package_registry"},
			Vault:     VaultLocation{Mount: "secret", Path: "parent-group-governance/gitlab/platform-foundation-deploy-token"},
		},
		ProjectPath: "example-group/platform-foundation",
		GitLab:      gl,
		Vault:       vault,
	}

	created, err := issuance.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !created {
		t.Fatal("expected created=true when token was absent")
	}
	if gl.createCall != 1 || vault.writeCalls != 1 {
		t.Fatalf("expected 1 create and 1 write call, got create=%d write=%d", gl.createCall, vault.writeCalls)
	}
	want := map[string]any{"username": "gitlab+deploy-token-9", "token": "gldt-new"}
	if !reflect.DeepEqual(vault.written, want) {
		t.Fatalf("written=%v, want=%v", vault.written, want)
	}
}

func TestProjectDeployTokenIssuanceSkipsWhenActiveAndStored(t *testing.T) {
	gl := &fakeDeployTokenGitLab{
		hasProject: true,
		tokens: []gitlabapi.ProjectDeployToken{{
			Name:     "platform-foundation-package-reader",
			Username: "gitlab+deploy-token-7",
			Scopes:   []string{"read_package_registry"},
		}},
	}
	vault := &fakeSecretMapStore{
		found: true,
		data:  map[string]string{"username": "gitlab+deploy-token-7", "token": "gldt-existing"},
	}
	issuance := ProjectDeployTokenIssuance{
		Config: ProjectDeployTokenConfig{
			Project:   "platform-foundation",
			TokenName: "platform-foundation-package-reader",
			Scopes:    []string{"read_package_registry"},
			Vault:     VaultLocation{Mount: "secret", Path: "parent-group-governance/gitlab/platform-foundation-deploy-token"},
		},
		ProjectPath: "example-group/platform-foundation",
		GitLab:      gl,
		Vault:       vault,
	}

	created, err := issuance.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if created {
		t.Fatal("expected created=false when active token is already stored")
	}
	if gl.createCall != 0 || vault.writeCalls != 0 {
		t.Fatalf("expected 0 create/write calls, got create=%d write=%d", gl.createCall, vault.writeCalls)
	}
}

func TestProjectDeployTokenIssuanceMissingProject(t *testing.T) {
	gl := &fakeDeployTokenGitLab{hasProject: false}
	vault := &fakeSecretMapStore{}
	issuance := ProjectDeployTokenIssuance{
		Config: ProjectDeployTokenConfig{
			Project:   "platform-foundation",
			TokenName: "platform-foundation-package-reader",
			Scopes:    []string{"read_package_registry"},
			Vault:     VaultLocation{Mount: "secret", Path: "parent-group-governance/gitlab/platform-foundation-deploy-token"},
		},
		ProjectPath: "example-group/platform-foundation",
		GitLab:      gl,
		Vault:       vault,
	}

	_, err := issuance.Run(context.Background())
	if !errors.Is(err, ErrMissingProjects) {
		t.Fatalf("expected ErrMissingProjects, got %v", err)
	}
}

func TestProjectDeployTokenIssuanceValidationErrors(t *testing.T) {
	cases := []ProjectDeployTokenIssuance{
		{},
		{Config: ProjectDeployTokenConfig{Project: "p", TokenName: "t", Scopes: []string{"s"}}},
		{Config: ProjectDeployTokenConfig{Project: "p", TokenName: "t", Scopes: []string{"s"}, Vault: VaultLocation{Mount: "m", Path: "p"}}},
	}
	for i, tc := range cases {
		if _, err := tc.Run(context.Background()); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
}

func TestProjectDeployTokenIssuanceReissuesOnUsernameMismatch(t *testing.T) {
	gl := &fakeDeployTokenGitLab{
		hasProject: true,
		tokens: []gitlabapi.ProjectDeployToken{{
			Name:     "platform-foundation-package-reader",
			Username: "gitlab+deploy-token-other",
			Scopes:   []string{"read_package_registry"},
		}},
		created: gitlabapi.ProjectDeployToken{
			Name:     "platform-foundation-package-reader",
			Username: "gitlab+deploy-token-10",
			Token:    "gldt-fresh",
			Scopes:   []string{"read_package_registry"},
		},
	}
	vault := &fakeSecretMapStore{
		found: true,
		data:  map[string]string{"username": "gitlab+deploy-token-stale", "token": "gldt-stale"},
	}
	issuance := ProjectDeployTokenIssuance{
		Config: ProjectDeployTokenConfig{
			Project:   "platform-foundation",
			TokenName: "platform-foundation-package-reader",
			Scopes:    []string{"read_package_registry"},
			Vault:     VaultLocation{Mount: "secret", Path: "parent-group-governance/gitlab/platform-foundation-deploy-token"},
		},
		ProjectPath: "example-group/platform-foundation",
		GitLab:      gl,
		Vault:       vault,
	}

	created, err := issuance.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !created || gl.createCall != 1 || vault.writeCalls != 1 {
		t.Fatalf("expected re-issuance on username mismatch, got created=%v create=%d write=%d", created, gl.createCall, vault.writeCalls)
	}
}

func TestProjectDeployTokenIssuanceReissuesOnMissingScope(t *testing.T) {
	gl := &fakeDeployTokenGitLab{
		hasProject: true,
		tokens: []gitlabapi.ProjectDeployToken{{
			Name:     "platform-foundation-package-reader",
			Username: "gitlab+deploy-token-7",
			Scopes:   []string{"read_package_registry"},
		}},
		created: gitlabapi.ProjectDeployToken{
			Name:     "platform-foundation-package-reader",
			Username: "gitlab+deploy-token-11",
			Token:    "gldt-expanded",
			Scopes:   []string{"read_package_registry", "read_registry"},
		},
	}
	vault := &fakeSecretMapStore{
		found: true,
		data:  map[string]string{"username": "gitlab+deploy-token-7", "token": "gldt-existing"},
	}
	issuance := ProjectDeployTokenIssuance{
		Config: ProjectDeployTokenConfig{
			Project:   "platform-foundation",
			TokenName: "platform-foundation-package-reader",
			Scopes:    []string{"read_package_registry", "read_registry"},
			Vault:     VaultLocation{Mount: "secret", Path: "parent-group-governance/gitlab/platform-foundation-deploy-token"},
		},
		ProjectPath: "example-group/platform-foundation",
		GitLab:      gl,
		Vault:       vault,
	}

	created, err := issuance.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !created || gl.createCall != 1 || vault.writeCalls != 1 {
		t.Fatalf("expected re-issuance when required scope is missing, got created=%v create=%d write=%d", created, gl.createCall, vault.writeCalls)
	}
}
