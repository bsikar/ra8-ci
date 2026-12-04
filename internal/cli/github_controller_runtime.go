// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/benchci/internal/catalog"
	"github.com/bsikar/benchci/internal/envnames"
	"github.com/bsikar/benchci/internal/github"
	"github.com/bsikar/benchci/internal/provision"
	"github.com/bsikar/benchci/internal/scaler"
	"github.com/bsikar/benchci/internal/store"
	"github.com/bsikar/benchci/labsupply"
	"github.com/bsikar/benchci/privatefile"
	"github.com/bsikar/benchci/scaleset"
)

type controllerStack struct {
	client          scaleset.Controller
	sshKeys         *provision.SSHAccessStore
	observer        *labRunnerObserver
	provisioner     *labNetworkProvisioner
	templateDigest  string
	prepareGuestSSH func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error)
	closeGather     func()
}

func (s *controllerStack) Close() {
	if s != nil && s.closeGather != nil {
		s.closeGather()
	}
}

type labRunnerObserver struct {
	inner       scaleset.Controller
	networkName string
	network     labsupply.NetworkLifecycle
	mu          sync.Mutex
	active      map[string]string
}

func (o *labRunnerObserver) setActive(instanceID, runID string) {
	if o == nil || instanceID == "" || runID == "" {
		return
	}
	o.mu.Lock()
	o.active[instanceID] = runID
	o.mu.Unlock()
}

func (o *labRunnerObserver) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	return o.inner.Get(ctx, identity)
}

func (o *labRunnerObserver) ClearInheritedProtection(ctx context.Context, identity scaleset.Identity) error {
	return o.inner.ClearInheritedProtection(ctx, identity)
}

func (o *labRunnerObserver) GetTemplate(ctx context.Context, templateID string) (scaleset.Template, error) {
	return o.inner.GetTemplate(ctx, templateID)
}

func (o *labRunnerObserver) NetworkPresent(ctx context.Context, name string) (bool, error) {
	present, err := o.inner.NetworkPresent(ctx, name)
	if err != nil || present || name != o.networkName || o.network.Present == nil {
		return present, err
	}
	type pair struct {
		instanceID string
		runID      string
	}
	o.mu.Lock()
	pairs := make([]pair, 0, len(o.active))
	for instanceID, runID := range o.active {
		pairs = append(pairs, pair{instanceID: instanceID, runID: runID})
	}
	o.mu.Unlock()
	for _, entry := range pairs {
		active, checkErr := o.network.Present(ctx, entry.runID, entry.instanceID)
		if checkErr != nil {
			return false, checkErr
		}
		if active {
			return true, nil
		}
	}
	return false, nil
}

type labNetworkProvisioner struct {
	base     *provision.TerraformRunnerProvisioner
	observer *labRunnerObserver
	keys     *provision.SSHAccessStore
}

var _ scaler.Provisioner = (*labNetworkProvisioner)(nil)

func (p *labNetworkProvisioner) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	return p.base.Get(ctx, identity)
}

func (p *labNetworkProvisioner) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	p.observer.setActive(spec.Target.InstanceID, spec.Target.RunID)
	if p.observer.network.Up != nil {
		if err := p.observer.network.Up(ctx, spec.Target.RunID, spec.Target.InstanceID); err != nil {
			return scaleset.Result{}, err
		}
	}
	return p.base.Clone(ctx, action, spec)
}

func (p *labNetworkProvisioner) Start(ctx context.Context, action scaleset.Action, identity scaleset.Identity) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	return p.base.Start(ctx, action, identity)
}

func (p *labNetworkProvisioner) Stop(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	return p.base.Stop(ctx, action, identity, proof)
}

func (p *labNetworkProvisioner) Destroy(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	result, err := p.base.Destroy(ctx, action, identity, proof)
	if err != nil {
		return result, err
	}
	if result.TerraformEvidence != nil && result.TerraformEvidence.Outcome == "succeeded" {
		if p.observer.network.Down != nil {
			if downErr := p.observer.network.Down(context.WithoutCancel(ctx), identity.RunID, identity.InstanceID); downErr != nil {
				return result, downErr
			}
		}
		if keyErr := p.keys.Remove(identity.ReservationID); keyErr != nil {
			return result, keyErr
		}
	}
	return result, nil
}

func (p *labNetworkProvisioner) Reconcile(ctx context.Context, operationID string, identity scaleset.Identity, kind, providerTaskID string) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	result, err := p.base.Reconcile(ctx, operationID, identity, kind, providerTaskID)
	if err != nil {
		return result, err
	}
	if kind == "destroy" && result.TerraformEvidence != nil && result.TerraformEvidence.Outcome == "succeeded" {
		if p.observer.network.Down != nil {
			if downErr := p.observer.network.Down(context.WithoutCancel(ctx), identity.RunID, identity.InstanceID); downErr != nil {
				return result, downErr
			}
		}
		if keyErr := p.keys.Remove(identity.ReservationID); keyErr != nil {
			return result, keyErr
		}
	}
	return result, nil
}

func openControllerStack(ctx context.Context, _ github.SessionConfig, st *store.Store, cfg controllerConfig) (*controllerStack, error) {
	if err := ensurePrivateDirectory(cfg.RuntimeDirectory); err != nil {
		return nil, fmt.Errorf("prepare controller runtime directory: %w", err)
	}
	stateDir := filepath.Join(cfg.RuntimeDirectory, "terraform-state")
	pluginDir := filepath.Join(cfg.RuntimeDirectory, "provider-cache")
	sshKeyDir := filepath.Join(cfg.RuntimeDirectory, "ssh-keys")
	for _, dir := range []string{stateDir, pluginDir, sshKeyDir} {
		if err := ensurePrivateDirectory(dir); err != nil {
			return nil, fmt.Errorf("prepare controller directory %s: %w", dir, err)
		}
	}
	if cfg.driver == nil {
		return nil, errors.New("controller driver was not resolved from configuration")
	}
	rt, closeGather, err := cfg.driver.Gather(ctx, labsupply.GatherInput{
		RepositoryRoot:   cfg.RepositoryRoot,
		WrapperHome:      cfg.WrapperHome,
		RuntimeDirectory: cfg.RuntimeDirectory,
	}, cfg.topology)
	if err != nil {
		return nil, err
	}
	keepGather := false
	defer func() {
		if !keepGather && closeGather != nil {
			closeGather()
		}
	}()
	if rt.Network.Present == nil || rt.Network.Up == nil || rt.Network.Down == nil {
		return nil, errors.New("provider did not supply a complete runner network lifecycle")
	}
	if rt.InstanceAllowed == nil || rt.PrepareGuestSSH == nil ||
		rt.BuildTerraformVariables == nil || rt.VerifyTerraformStateResource == nil {
		return nil, errors.New("provider did not supply required lifecycle hooks")
	}
	if rt.OperationTimeout == 0 {
		rt.OperationTimeout = 10 * time.Minute
	}
	client, err := cfg.driver.NewController(ctx, rt, cfg.topology)
	if err != nil {
		return nil, fmt.Errorf("open scale-set controller for %s: %w", cfg.Provider, err)
	}
	tpl, err := client.GetTemplate(ctx, cfg.topology.TemplateID)
	if err != nil {
		return nil, fmt.Errorf("read reviewed template %s: %w", cfg.topology.TemplateID, err)
	}
	if !digestHexPattern.MatchString(tpl.ConfigDigest) {
		return nil, errors.New("reviewed template returned an invalid config digest")
	}
	baoAddr, err := resolveOpenBaoAddress(cfg)
	if err != nil {
		return nil, err
	}
	tfSHA, ok := provision.PinnedOpenTofuBinarySHA256(goruntime.GOOS, goruntime.GOARCH)
	if !ok {
		return nil, fmt.Errorf("unsupported controller platform %s/%s for pinned OpenTofu", goruntime.GOOS, goruntime.GOARCH)
	}
	layout := rt.Terraform
	tfRuntime, err := provision.OpenPinnedTerraformRuntime(ctx, provision.TerraformConfig{
		BinaryPath:           cfg.TerraformBinaryPath,
		BinarySHA256:         tfSHA,
		Version:              cfg.TerraformVersion,
		CommandWrapper:       layout.CommandWrapper,
		WrapperHome:          cfg.WrapperHome,
		EnvironmentDirectory: layout.EnvironmentDirectory,
		StateDirectory:       stateDir,
		PluginCacheDirectory: pluginDir,
		ProviderCAFile:       rt.CAFile,
		OperationTimeout:     20 * time.Minute,
		Backend: provision.HTTPBackendConfig{
			ServerURL:             cfg.StateBackend.ServerURL,
			ClientCertificateFile: cfg.StateBackend.ClientCertificateFile,
			ClientPrivateKeyFile:  cfg.StateBackend.ClientPrivateKeyFile,
			ServerCABundleFile:    cfg.StateBackend.ServerCABundleFile,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("open pinned OpenTofu runtime: %w", err)
	}
	sshKeys, err := provision.NewSSHAccessStore(sshKeyDir)
	if err != nil {
		return nil, fmt.Errorf("open reservation SSH key store: %w", err)
	}
	profiles := buildRunnerProfiles(cfg)
	observer := &labRunnerObserver{
		inner:       client,
		networkName: cfg.topology.Network,
		network:     rt.Network,
		active:      make(map[string]string),
	}
	tfProv, err := provision.NewTerraformRunnerProvisioner(tfRuntime, st, observer, sshKeys, provision.TerraformRunnerConfig{
		Actor:                cfg.Actor,
		ProviderEndpoint:     rt.Endpoint,
		OpenBaoAddress:       baoAddr,
		OpenBaoKVMount:       cfg.OpenBaoKVMount,
		OpenBaoSecretPath:    cfg.OpenBaoSecretPath,
		Profiles:             profiles,
		ModuleDirectory:      layout.ModuleDirectory,
		VMResourceType:       layout.VMResourceType,
		VMResourceName:       layout.VMResourceName,
		EndpointVariableName: layout.EndpointVariableName,
		InstanceAllowed:      rt.InstanceAllowed,
		BuildVariables:       rt.BuildTerraformVariables,
		VerifyStateResource:  rt.VerifyTerraformStateResource,
	})
	if err != nil {
		return nil, fmt.Errorf("construct Terraform runner provisioner: %w", err)
	}
	keepGather = true
	return &controllerStack{
		client:          client,
		sshKeys:         sshKeys,
		observer:        observer,
		provisioner:     &labNetworkProvisioner{base: tfProv, observer: observer, keys: sshKeys},
		templateDigest:  tpl.ConfigDigest,
		prepareGuestSSH: rt.PrepareGuestSSH,
		closeGather:     closeGather,
	}, nil
}

func buildRunnerProfiles(cfg controllerConfig) map[string]provision.TerraformRunnerProfile {
	profiles := make(map[string]provision.TerraformRunnerProfile, len(cfg.topology.InstanceIDs))
	for _, id := range cfg.topology.InstanceIDs {
		profile := cfg.topology.Profiles[id]
		runnerName := cfg.runnerNames[id]
		if profile.RunnerName == "" {
			profile.RunnerName = runnerName
		}
		guestOS := profile.GuestOS
		if guestOS == "" {
			guestOS = cfg.topology.GuestOS
		}
		profiles[id] = provision.TerraformRunnerProfile{
			InstanceID:   id,
			GuestOS:      guestOS,
			Name:         profile.Name,
			RunnerName:   runnerName,
			TemplateID:   cfg.topology.TemplateID,
			TemplateName: cfg.topology.TemplateName,
			Location:     cfg.topology.Location,
			Scope:        cfg.topology.Scope,
			Storage:      cfg.topology.Storage,
			Network:      cfg.topology.Network,
			Cores:        profile.Cores,
			MemoryMB:     profile.MemoryMB,
			IPv4Address:  profile.IPv4Address,
			IPv4Gateway:  profile.IPv4Gateway,
			UserName:     profile.UserName,
			Labels:       maps.Clone(profile.Labels),
		}
	}
	return profiles
}

func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	return privatefile.CheckDirectory(path)
}

func resolveOpenBaoAddress(cfg controllerConfig) (string, error) {
	if cfg.OpenBaoAddress != "" {
		return cfg.OpenBaoAddress, nil
	}
	envPath := filepath.Join(cfg.WrapperHome, ".config", "ra8ci", "openbao-terraform.env")
	if override := strings.TrimSpace(os.Getenv("RA8_TERRAFORM_CREDENTIALS")); override != "" {
		envPath = override
	}
	if err := privatefile.Check(envPath); err != nil {
		return "", fmt.Errorf("OpenBao credentials file policy: %w", err)
	}
	handle, err := os.Open(envPath)
	if err != nil {
		return "", fmt.Errorf("open OpenBao credentials file: %w", err)
	}
	defer handle.Close()
	scanner := bufio.NewScanner(handle)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "BAO_ADDR=") {
			addr := strings.TrimSpace(strings.TrimPrefix(line, "BAO_ADDR="))
			if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
				return addr, nil
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", errors.New("BAO_ADDR not found in OpenBao credentials file")
}

func githubListenController(ctx context.Context, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github listen requires a context and output writer")
	}
	sessionCfg, enabled, err := github.LoadSessionConfigFromEnv()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("GitHub scale-set integration is not configured")
	}
	if err := validateReapSessionConfig(sessionCfg, envnames.GetVariable); err != nil {
		return err
	}
	ctrlPath := strings.TrimSpace(envnames.GetVariable(envControllerConfigFile))
	if ctrlPath == "" {
		return fmt.Errorf("ra8ci github listen requires %s", envControllerConfigFile)
	}
	ctrlCfg, err := loadControllerConfig(ctrlPath)
	if err != nil {
		return err
	}
	maxConcurrentVMs, err := parseMaxConcurrentVMs()
	if err != nil {
		return err
	}
	manifest, taskCatalog, err := catalog.LoadExternal()
	if err == nil && taskCatalog == nil {
		// Verify that an embedded catalog is available for this build.
		_, err = catalog.Load()
	}
	if err != nil {
		return fmt.Errorf("validate worker task catalog: %w", err)
	}
	dsn := strings.TrimSpace(envnames.Get("DATABASE_URL"))
	if dsn == "" {
		return errors.New("ra8ci github listen requires BENCHCI_DATABASE_URL")
	}
	policy, err := ctrlCfg.Policy.newPolicy(sessionCfg.Owner)
	if err != nil {
		return err
	}
	stateKey, err := loadTerraformStateKey(envnames.GetVariable(envTerraformStateKeyFile))
	if err != nil {
		return err
	}
	metadata, err := github.NewMetadataResolver(github.MetadataConfig{
		AppClientID:    sessionCfg.AppClientID,
		InstallationID: sessionCfg.InstallationID,
		PrivateKeyFile: sessionCfg.PrivateKeyFile,
		Owner:          sessionCfg.Owner,
		Repository:     ctrlCfg.Policy.Repository,
	})
	if err != nil {
		clear(stateKey)
		return err
	}
	policy.SetPullRequestBaseResolver(metadata.ResolvePullRequestBaseBranch)
	st, err := store.OpenWithTerraformStateKey(ctx, dsn, stateKey)
	clear(stateKey)
	if err != nil {
		return fmt.Errorf("open store for GitHub controller: %w", err)
	}
	defer st.Close()
	if maxConcurrentVMs > 0 {
		if err := st.SetMaxActiveRunnerVMs(maxConcurrentVMs); err != nil {
			return err
		}
	}
	inbox, err := github.NewStoreInbox(st, sessionCfg.ScaleSetID)
	if err != nil {
		return err
	}
	stack, err := openControllerStack(ctx, sessionCfg, st, ctrlCfg)
	if err != nil {
		return err
	}
	defer stack.Close()

	controllerSession, err := github.OpenControllerWithHandlerFactory(ctx, sessionCfg, inbox, policy,
		20*time.Minute, func(session *github.Session) (github.Handler, error) {
			runnerObserver, err := scaler.NewGitHubRunnerObserver(int64(sessionCfg.ScaleSetID), ctrlCfg.instanceNames, ctrlCfg.runnerNames, session)
			if err != nil {
				return nil, err
			}
			bootstrapper := &sshGuestBootstrapper{
				cfg:             ctrlCfg,
				keys:            stack.sshKeys,
				store:           st,
				session:         session,
				prepareGuestSSH: stack.prepareGuestSSH,
				catalogManifest: manifest,
				catalogDigest:   taskCatalog.Digest(),
			}
			return scaler.NewHandler(scaler.Options{
				Actor:             ctrlCfg.Actor,
				ScaleSetID:        int64(sessionCfg.ScaleSetID),
				Provider:          ctrlCfg.Provider,
				InstanceIDs:       ctrlCfg.topology.InstanceIDs,
				InstanceNames:     ctrlCfg.instanceNames,
				RunnerNames:       ctrlCfg.runnerNames,
				Location:          ctrlCfg.topology.Location,
				Scope:             ctrlCfg.topology.Scope,
				Storage:           ctrlCfg.topology.Storage,
				TemplateID:        ctrlCfg.topology.TemplateID,
				TemplateName:      ctrlCfg.topology.TemplateName,
				TemplateDigest:    stack.templateDigest,
				CleanupApprovalID: ctrlCfg.CleanupApprovalID,
				UnclaimedLease:    time.Duration(ctrlCfg.UnclaimedLeaseSeconds) * time.Second,
			}, st, stack.provisioner, metadata, bootstrapper, runnerObserver, policy)
		})
	if err != nil {
		return err
	}
	if maxConcurrentVMs > 0 {
		globalCap := maxConcurrentVMs
		provider := ctrlCfg.Provider
		location := ctrlCfg.topology.Location
		scaleSetID := int64(sessionCfg.ScaleSetID)
		maxRunners := sessionCfg.MaxRunners
		controllerSession.SetCapacityFunc(func(callCtx context.Context) (int, error) {
			totalActive, err := st.CountActiveRunnerVMs(callCtx, provider, location)
			if err != nil {
				return 0, err
			}
			myActive, err := st.CountActiveRunnerVMsForScaleSet(callCtx, scaleSetID)
			if err != nil {
				return 0, err
			}
			return effectiveScaleSetCapacity(maxRunners, globalCap, totalActive, myActive), nil
		})
	}
	listening := map[string]any{
		"status":       "listening",
		"owner":        sessionCfg.Owner,
		"repository":   ctrlCfg.Policy.Repository,
		"scale_set_id": sessionCfg.ScaleSetID,
		"max_runners":  sessionCfg.MaxRunners,
	}
	if maxConcurrentVMs > 0 {
		listening["max_concurrent_vms"] = maxConcurrentVMs
	}
	_ = json.NewEncoder(out).Encode(listening)
	runErr := controllerSession.Run(ctx)
	if runErr != nil && ctx.Err() != nil && isOnlyContextCanceled(runErr) {
		_ = json.NewEncoder(out).Encode(map[string]any{
			"status":       "stopped",
			"scale_set_id": sessionCfg.ScaleSetID,
		})
		return nil
	}
	return runErr
}

func parseMaxConcurrentVMs() (int, error) {
	raw := strings.TrimSpace(envnames.Get("MAX_CONCURRENT_VMS"))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 1000 {
		return 0, fmt.Errorf("BENCHCI_MAX_CONCURRENT_VMS must be an integer between 0 and 1000, got %q", raw)
	}
	return n, nil
}

func effectiveScaleSetCapacity(maxRunners, globalCap, totalActive, myActive int) int {
	return min(maxRunners, max(myActive, max(0, globalCap-max(0, totalActive-myActive))))
}

func isOnlyContextCanceled(err error) bool {
	if err == nil {
		return false
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, item := range multi.Unwrap() {
			if item != nil && !isOnlyContextCanceled(item) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, context.Canceled)
}
