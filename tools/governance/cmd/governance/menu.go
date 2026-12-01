package main

import (
	"context"
	"errors"
	"strings"

	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/config"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/converge"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/internal/ui"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/secretrotate"
	"gitlab.com/csning1998-lab/parent-group-governance/tools/governance/pkg/vaultclient"
)

const msgInvalidOption = "Invalid option"

type menuOption struct {
	label string
	run   func(ctx context.Context) error
}

// buildMenuOptions returns the six-category interactive root menu with Quit last.
func (a *app) buildMenuOptions() []menuOption {
	return []menuOption{
		{"Status & Converge", func(ctx context.Context) error {
			return a.runSubmenu(ctx, "Status & Converge", a.buildStatusMenuOptions())
		}},
		{"Host Prerequisites", func(ctx context.Context) error {
			return a.runSubmenu(ctx, "Host Prerequisites", a.buildHostMenuOptions())
		}},
		{"Bastion Vault", func(ctx context.Context) error { return a.runSubmenu(ctx, "Bastion Vault", a.buildVaultMenuOptions()) }},
		{"Credentials & Registry", func(ctx context.Context) error {
			return a.runSubmenu(ctx, "Credentials & Registry", a.buildCredentialsMenuOptions())
		}},
		{"Terraform & State Audit", func(ctx context.Context) error {
			return a.runSubmenu(ctx, "Terraform & State Audit", a.buildTerraformMenuOptions())
		}},
		{"Quit", nil},
	}
}

func (a *app) printVaultStatusBanner(ctx context.Context) {
	if len(a.credentials) > 0 {
		keys := make([]string, len(a.credentials))
		for i, cred := range a.credentials {
			keys[i] = cred.Key
		}
		a.out.Print(ui.Info, "Declared credentials: "+strings.Join(keys, ", "))
		a.out.PrintDivider("")
	}

	bastion := vaultclient.InspectStatus(ctx, a.newBastionVaultConfig())
	switch {
	case !bastion.Reachable:
		a.out.Print(ui.Error, "Bastion Vault: Stopped")
	case !bastion.Initialized:
		a.out.Print(ui.Warn, "Bastion Vault: Running (Not Initialized)")
	case bastion.Sealed:
		a.out.Print(ui.Warn, "Bastion Vault: Running (Sealed)")
	default:
		a.out.Print(ui.OK, "Bastion Vault: Running (Unsealed)")
		if vaultclient.ReadTokenFile(a.home) != "" {
			a.out.Print(ui.Warn, "Root token present in ~/.vault-token. Run [Vault] Revoke Root Token After Bootstrap once bootstrap ends.")
		}
	}

	a.out.PrintDivider("")
}

func (a *app) runMenu(ctx context.Context) error {
	options := a.buildMenuOptions()

	a.out.Print(ui.Info, "======= Governance executor =======")
	a.out.PrintDivider("")

	env, err := config.BootstrapEnv(a.root, a.out)
	if err != nil {
		return err
	}
	a.env = env
	a.printVaultStatusBanner(ctx)

	labels := make([]string, len(options))
	for i, opt := range options {
		labels[i] = opt.label
	}

	for {
		index, ok := a.out.PromptSelect(a.in, "Please select an action:", labels)
		if !ok {
			a.out.Print(ui.Error, msgInvalidOption)
			continue
		}
		chosen := options[index]
		if chosen.run == nil {
			a.out.Print(ui.Info, "Exiting.")
			return nil
		}
		if err := chosen.run(ctx); err != nil {
			if errors.As(err, new(*menuBackError)) {
				continue
			}
			return err
		}
		return nil
	}
}

const msgMenuBack = "menu back"

func (a *app) runSubmenu(ctx context.Context, title string, options []menuOption) error {
	labels := make([]string, len(options))
	for i, opt := range options {
		labels[i] = opt.label
	}
	for {
		a.out.PrintDivider("")
		index, ok := a.out.PromptSelect(a.in, title+" (select an action):", labels)
		if !ok {
			a.out.Print(ui.Error, msgInvalidOption)
			continue
		}
		chosen := options[index]
		if chosen.run == nil {
			return &menuBackError{}
		}
		return chosen.run(ctx)
	}
}

type menuBackError struct{}

func (*menuBackError) Error() string { return msgMenuBack }

// runReconcileCredentialMenu reconciles each selected Vault credential in turn without stopping on a single failure.
func (a *app) runReconcileCredentialMenu(ctx context.Context) error {
	if len(a.credentials) == 0 {
		a.out.Print(ui.Warn, "No credentials declared in workstation-topology.yaml.")
		return nil
	}
	client, err := a.newRotationClient()
	if err != nil {
		return err
	}

	var keys []string
	for _, cred := range a.credentials {
		if secretrotate.Exists(ctx, client, cred.Spec) {
			keys = append(keys, cred.Key)
		}
	}
	if len(keys) == 0 {
		a.out.Print(ui.Warn, "No credentials have a value in Vault yet; nothing to reconcile.")
		return nil
	}

	a.out.PrintDivider("")
	a.out.Print(ui.Info, "Credentials with a value in Vault:")
	indices, ok := a.out.PromptMultiSelect(a.in, "Select credentials to reconcile (e.g. 1,2,3 or 1 2 3):", keys)
	if !ok {
		a.out.Print(ui.Error, msgInvalidOption)
		return nil
	}
	return a.runSelectedCredentials(keys, indices, func(key string) error {
		return a.reconcileCredential(ctx, key)
	})
}

// runRotateCredentialMenu rotates each selected credential in turn without stopping on a single failure.
func (a *app) runRotateCredentialMenu(ctx context.Context) error {
	if len(a.credentials) == 0 {
		a.out.Print(ui.Warn, "No credentials declared in workstation-topology.yaml.")
		return nil
	}
	keys := make([]string, len(a.credentials))
	labels := make([]string, len(a.credentials))

	client, err := a.newRotationClient()
	for i, cred := range a.credentials {
		keys[i] = cred.Key
		status := "status unknown"
		if err == nil && secretrotate.Exists(ctx, client, cred.Spec) {
			status = "created"
		} else if err == nil {
			status = "not created"
		}
		labels[i] = cred.Key + " [" + status + "]"
	}

	a.out.PrintDivider("")
	a.out.Print(ui.Info, "Current credential status:")
	indices, ok := a.out.PromptMultiSelect(a.in, "Select credentials to rotate (e.g. 1,2,3 or 1 2 3):", labels)
	if !ok {
		a.out.Print(ui.Error, msgInvalidOption)
		return nil
	}
	return a.runSelectedCredentials(keys, indices, func(key string) error {
		return a.rotateCredential(ctx, key)
	})
}

func (a *app) runSelectedCredentials(keys []string, indices []int, run func(string) error) error {
	var lastErr error
	for _, index := range indices {
		if err := run(keys[index]); err != nil {
			a.out.Print(ui.Error, keys[index]+": "+err.Error())
			lastErr = err
		}
	}
	return lastErr
}

func (a *app) buildStatusMenuOptions() []menuOption {
	return []menuOption{
		{"[Status] View Workstation DAG Status (Fast)", func(ctx context.Context) error { return a.runStatus(ctx, converge.ObserveFast, "") }},
		{"[Status] View Workstation DAG Status (Deep)", func(ctx context.Context) error { return a.runStatus(ctx, converge.ObserveDeep, "") }},
		{"[Converge] Plan Convergence (Dry-Run)", func(ctx context.Context) error { return a.runConverge(ctx, convergeFlags{dryRun: true}) }},
		{"[Converge] Converge All Ready Nodes", func(ctx context.Context) error { return a.runConverge(ctx, convergeFlags{}) }},
		{"Back", nil},
	}
}

func (a *app) buildHostMenuOptions() []menuOption {
	return []menuOption{
		{"[Host] Apply All Workstation Prerequisites", func(ctx context.Context) error { return a.runHostAll(ctx) }},
		{"[Host] Verify Host IaC Tools", func(ctx context.Context) error { return a.verifyEnvironment() }},
		{"[Host] Apply Workstation SELinux Policy and File Contexts", func(ctx context.Context) error { return a.runHostSELinuxPlaybook(ctx) }},
		{"[Host] Apply Workstation Libvirt Network and Bastion Vault Prerequisites", func(ctx context.Context) error { return a.runHostLibvirtPlaybook(ctx) }},
		{"[Host] Apply Workstation Vault Proxies", func(ctx context.Context) error { return a.runHostVaultProxyPlaybook(ctx) }},
		{"[Host] Apply Workstation Vault Audit Check", func(ctx context.Context) error { return a.runHostVaultAuditPlaybook(ctx) }},
		{"[Host] Apply Host Telemetry Scrape Network", func(ctx context.Context) error { return a.runHostTelemetryPlaybook(ctx) }},
		{"Back", nil},
	}
}

func (a *app) buildVaultMenuOptions() []menuOption {
	return []menuOption{
		{"[Vault] Set up TLS for Bastion Vault", func(ctx context.Context) error { return a.generateVaultTLS(ctx) }},
		{"[Vault] Initialize Bastion Vault", func(ctx context.Context) error { return a.initVault(ctx) }},
		{"[Vault] Enable KV-v2 Engine", func(ctx context.Context) error { return a.enableVaultKV(ctx) }},
		{"[Vault] Unseal Bastion Vault", func(ctx context.Context) error { return a.unsealVault(ctx) }},
		{"[Vault] Revoke Root Token After Bootstrap", func(ctx context.Context) error { return a.revokeRootToken(ctx) }},
		{"[Vault] Generate Root Token for Break-Glass", func(ctx context.Context) error { return a.generateRootToken(ctx) }},
		{"[Vault] Emergency Unauthenticated Break-Glass Generate-Root", func(ctx context.Context) error { return a.breakGlassUnauthGenerateRoot(ctx) }},
		{"Back", nil},
	}
}

func (a *app) buildCredentialsMenuOptions() []menuOption {
	options := []menuOption{
		{"[Credentials] Rotate Service Admin Passwords", func(ctx context.Context) error { return a.runRotateCredentialMenu(ctx) }},
		{"[Credentials] Reconcile Service Admin Passwords with the Live Service", func(ctx context.Context) error { return a.runReconcileCredentialMenu(ctx) }},
	}
	if a.issuedTokens.SonarQubeAnalysisToken.UserTokensEndpoint != "" {
		options = append(options,
			menuOption{"[Credentials] Issue the SonarQube Analysis Token", func(ctx context.Context) error { return a.issueSonarQubeAnalysisToken(ctx) }},
		)
	}
	if a.issuedTokens.GitLabGroupRunner.ConfigPath != "" {
		options = append(options,
			menuOption{"[Credentials] Register the GitLab Group Runner", func(ctx context.Context) error { return a.registerGitLabGroupRunner(ctx) }},
		)
	}
	if len(a.issuedTokens.CodeReviewerVariables.BotTokens) > 0 {
		options = append(options,
			menuOption{"[Credentials] Publish the Code Reviewer Variables", func(ctx context.Context) error { return a.publishCodeReviewerVariables(ctx) }},
		)
	}
	if a.issuedTokens.PlatformFoundationDeployToken.Project != "" {
		options = append(options,
			menuOption{"[Credentials] Issue the Platform Foundation Deploy Token", func(ctx context.Context) error { return a.issuePlatformFoundationDeployToken(ctx) }},
		)
	}
	if a.issuedTokens.GalaxyAPIToken.Project != "" {
		options = append(options,
			menuOption{"[Credentials] Sync the Ansible Galaxy API Token", func(ctx context.Context) error { return a.issueGalaxyAPIToken(ctx) }},
		)
	}
	options = append(options,
		menuOption{"[Registry] Record Collection SHA256", func(ctx context.Context) error { return a.recordCollectionInteractive(ctx) }},
	)
	return append(options, menuOption{"Back", nil})
}

func (a *app) buildTerraformMenuOptions() []menuOption {
	return []menuOption{
		{"[Terraform] Audit State Secrets", func(ctx context.Context) error { return a.runStateAuditMenu(ctx) }},
		{"Back", nil},
	}
}
