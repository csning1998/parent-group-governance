package issuedtokens

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/gitlabapi"
)

// fakeSecretReader returns a fixed value per Vault field and counts the reads.
type fakeSecretReader struct {
	values map[VaultField]string
	err    error
	reads  int
}

func (f *fakeSecretReader) ReadField(_ context.Context, field VaultField) (string, error) {
	f.reads++
	if f.err != nil {
		return "", f.err
	}
	return f.values[field], nil
}

// fakeProjectVariables answers the presence of each project and records every variable write.
type fakeProjectVariables struct {
	present map[string]bool
	writes  []string
}

func (f *fakeProjectVariables) HasProject(_ context.Context, projectPath string) (bool, error) {
	return f.present[projectPath], nil
}

func (f *fakeProjectVariables) UpsertProjectVariable(_ context.Context, projectPath string, v gitlabapi.Variable) error {
	if !v.Masked || !v.Hidden || !v.Raw || v.Protected {
		return errors.New("unexpected flags on " + v.Key)
	}
	f.writes = append(f.writes, projectPath+" "+v.Key+"="+v.Value)
	return nil
}

var (
	reviewerBotField = VaultField{Mount: "secret", Path: "gitlab-ci-with-code-reviewer/integration/code-reviewer-bot", Field: "token"}
	tagBotField      = VaultField{Mount: "secret", Path: "gitlab-ci-with-code-reviewer/integration/auto-version-tag-bot", Field: "token"}
	reviewerConfig   = CodeReviewerVariablesConfig{BotTokens: []ReviewerBotToken{
		{Vault: reviewerBotField, VariableKeys: []string{"REVIEW_MR_REVIEWER"}},
		{Vault: tagBotField, VariableKeys: []string{"TAG_PUSH_TOKEN"}},
	}}
)

// TestCodeReviewerVariablesPublicationRun asserts the writes into every listed project and the refusal before any write.
func TestCodeReviewerVariablesPublicationRun(t *testing.T) {
	cases := map[string]publicationCase{
		"every listed project receives every variable": {
			projects:  []string{"example-group/example-governance", "example-group/example-reviewer"},
			wantReads: 2,
			wantWrites: []string{
				"example-group/example-governance REVIEW_MR_REVIEWER=reviewer-token",
				"example-group/example-governance TAG_PUSH_TOKEN=tag-token",
				"example-group/example-reviewer REVIEW_MR_REVIEWER=reviewer-token",
				"example-group/example-reviewer TAG_PUSH_TOKEN=tag-token",
			},
		},
		"absent projects stop the publication before any read or write": {
			projects:    []string{"example-group/example-governance", "personal/absent-one", "personal/absent-two"},
			wantErr:     ErrMissingProjects,
			wantMissing: []string{"personal/absent-one", "personal/absent-two"},
		},
		"a failed Vault read writes nothing": {
			projects:  []string{"example-group/example-governance"},
			vaultErr:  errors.New("permission denied"),
			wantErr:   errors.New("permission denied"),
			wantReads: 1,
		},
		"an empty bot token list writes nothing": {
			projects:      []string{"example-group/example-governance"},
			emptyBotToken: true,
			wantErr:       ErrNoBotTokens,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			vault := &fakeSecretReader{values: map[VaultField]string{reviewerBotField: "reviewer-token", tagBotField: "tag-token"}, err: tc.vaultErr}
			gitlab := &fakeProjectVariables{present: map[string]bool{
				"example-group/example-governance": true,
				"example-group/example-reviewer":   true,
			}}
			config := reviewerConfig
			if tc.emptyBotToken {
				config = CodeReviewerVariablesConfig{}
			}

			err := CodeReviewerVariablesPublication{Config: config, Projects: tc.projects, Vault: vault, GitLab: gitlab}.Run(context.Background())
			assertPublication(t, tc, err, vault, gitlab)
		})
	}
}

// publicationCase declares one publication scenario and the expected reads and writes.
type publicationCase struct {
	projects      []string
	emptyBotToken bool
	vaultErr      error
	wantErr       error
	wantMissing   []string
	wantReads     int
	wantWrites    []string
}

func assertPublication(t *testing.T, tc publicationCase, err error, vault *fakeSecretReader, gitlab *fakeProjectVariables) {
	t.Helper()
	assertRunnerError(t, err, tc.wantErr)
	for _, path := range tc.wantMissing {
		if !strings.Contains(err.Error(), path) {
			t.Fatalf("the error %v lacks %s", err, path)
		}
	}
	if vault.reads != tc.wantReads || !slices.Equal(gitlab.writes, tc.wantWrites) {
		t.Fatalf("got %d reads and writes %v, want %d reads and writes %v", vault.reads, gitlab.writes, tc.wantReads, tc.wantWrites)
	}
}

// TestWorkstationTopologyOmitsLegacyReviewerAliases verifies workstation-topology.yaml publishes only REVIEW_MR_REVIEWER for the reviewer bot token.
func TestWorkstationTopologyOmitsLegacyReviewerAliases(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "..", "..", "workstation-topology.yaml"))
	if err != nil {
		t.Fatalf("load workstation-topology.yaml: %v", err)
	}
	if len(cfg.CodeReviewerVariables.BotTokens) == 0 {
		t.Fatal("workstation-topology.yaml declares no code_reviewer_variables.bot_tokens")
	}
	gotKeys := cfg.CodeReviewerVariables.BotTokens[0].VariableKeys
	wantKeys := []string{"REVIEW_MR_REVIEWER"}
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("bot_tokens[0].variable_keys = %v, want %v", gotKeys, wantKeys)
	}

	vault := &fakeSecretReader{values: map[VaultField]string{reviewerBotField: "reviewer-token", tagBotField: "tag-token"}}
	gitlab := &fakeProjectVariables{present: map[string]bool{"example-group/example-project": true}}
	if err := (CodeReviewerVariablesPublication{
		Config:   cfg.CodeReviewerVariables,
		Projects: []string{"example-group/example-project"},
		Vault:    vault,
		GitLab:   gitlab,
	}).Run(context.Background()); err != nil {
		t.Fatalf("publish from workstation-topology.yaml: %v", err)
	}
	for _, write := range gitlab.writes {
		if strings.Contains(write, "CLAUDE_MR_REVIEWER") || strings.Contains(write, "GEMINI_MR_REVIEWER") {
			t.Fatalf("unexpected legacy reviewer alias write: %s", write)
		}
	}
	wantWrites := []string{
		"example-group/example-project REVIEW_MR_REVIEWER=reviewer-token",
		"example-group/example-project TAG_PUSH_TOKEN=tag-token",
	}
	if !slices.Equal(gitlab.writes, wantWrites) {
		t.Fatalf("got writes %v, want %v", gitlab.writes, wantWrites)
	}
}
