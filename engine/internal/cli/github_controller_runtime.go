// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie
// FILE-SIZE-OK: GitHub scale-set controller runtime session, multi-tier routing, and unclaimed reaper wiring

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type controllerStack struct {
	client          scaleset.Controller
	sshKeys         *provision.SSHAccessStore
	observer        *labRunnerObserver
	provisioner     *labNetworkProvisioner
	templateDigest  string
	prepareGuestSSH func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error)
	checkBudget     func(context.Context) (labsupply.BudgetSnapshot, error)
	availableSlots  func(context.Context) (int, error)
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
	base            *provision.TerraformRunnerProvisioner
	direct          scaleset.Controller
	observer        *labRunnerObserver
	keys            *provision.SSHAccessStore
	instanceAllowed func(string) bool
	setSSHPublicKey func(reservationID, sshPublicKey string) error
}

var _ scaler.Provisioner = (*labNetworkProvisioner)(nil)

func (p *labNetworkProvisioner) allowInstance(instanceID string) error {
	if p.instanceAllowed != nil && !p.instanceAllowed(instanceID) {
		return scaleset.ErrInvalid
	}
	return nil
}

func (p *labNetworkProvisioner) cleanupAfterDestroy(ctx context.Context, identity scaleset.Identity) error {
	if p.observer != nil && p.observer.network.Down != nil {
		if downErr := p.observer.network.Down(context.WithoutCancel(ctx), identity.RunID, identity.InstanceID); downErr != nil {
			return downErr
		}
	}
	if p.keys != nil {
		if keyErr := p.keys.Remove(identity.ReservationID); keyErr != nil {
			return keyErr
		}
	}
	return nil
}

func (p *labNetworkProvisioner) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	if p.direct != nil {
		if err := p.allowInstance(identity.InstanceID); err != nil {
			return scaleset.VM{}, err
		}
		return p.direct.Get(ctx, identity)
	}
	return p.base.Get(ctx, identity)
}

func (p *labNetworkProvisioner) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	p.observer.setActive(spec.Target.InstanceID, spec.Target.RunID)
	if p.observer.network.Up != nil {
		if err := p.observer.network.Up(ctx, spec.Target.RunID, spec.Target.InstanceID); err != nil {
			return scaleset.Result{}, err
		}
	}
	if p.direct != nil {
		if err := p.allowInstance(spec.Target.InstanceID); err != nil {
			return scaleset.Result{}, err
		}
		if p.keys == nil {
			return scaleset.Result{}, errors.New("direct provisioner requires reservation SSH key store")
		}
		key, err := p.keys.Ensure(spec.Target.ReservationID)
		if err != nil {
			return scaleset.Result{}, fmt.Errorf("ensure reservation SSH key: %w", err)
		}
		if p.setSSHPublicKey != nil {
			if err := p.setSSHPublicKey(spec.Target.ReservationID, key.PublicKey); err != nil {
				return scaleset.Result{}, fmt.Errorf("set reservation SSH public key: %w", err)
			}
		}
		return p.direct.Clone(ctx, action, spec)
	}
	return p.base.Clone(ctx, action, spec)
}

func (p *labNetworkProvisioner) Start(ctx context.Context, action scaleset.Action, identity scaleset.Identity) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	if p.direct != nil {
		if err := p.allowInstance(identity.InstanceID); err != nil {
			return scaleset.Result{}, err
		}
		return p.direct.Start(ctx, action, identity)
	}
	return p.base.Start(ctx, action, identity)
}

func (p *labNetworkProvisioner) Stop(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	if p.direct != nil {
		if err := p.allowInstance(identity.InstanceID); err != nil {
			return scaleset.Result{}, err
		}
		return p.direct.Stop(ctx, action, identity, proof)
	}
	return p.base.Stop(ctx, action, identity, proof)
}

func (p *labNetworkProvisioner) Destroy(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	if p.direct != nil {
		if err := p.allowInstance(identity.InstanceID); err != nil {
			return scaleset.Result{}, err
		}
		result, err := p.direct.Destroy(ctx, action, identity, proof)
		if err != nil {
			return result, err
		}
		if cleanupErr := p.cleanupAfterDestroy(ctx, identity); cleanupErr != nil {
			return result, cleanupErr
		}
		return result, nil
	}
	result, err := p.base.Destroy(ctx, action, identity, proof)
	if err != nil {
		return result, err
	}
	if result.TerraformEvidence != nil && result.TerraformEvidence.Outcome == "succeeded" {
		if cleanupErr := p.cleanupAfterDestroy(ctx, identity); cleanupErr != nil {
			return result, cleanupErr
		}
	}
	return result, nil
}

func (p *labNetworkProvisioner) Reconcile(ctx context.Context, operationID string, identity scaleset.Identity, kind, providerTaskID string) (scaleset.Result, error) {
	p.observer.setActive(identity.InstanceID, identity.RunID)
	if p.direct != nil {
		if err := p.allowInstance(identity.InstanceID); err != nil {
			return scaleset.Result{}, err
		}
		result, err := p.direct.Reconcile(ctx, operationID, identity, kind, providerTaskID)
		if err != nil {
			return result, err
		}
		if kind == "destroy" {
			if cleanupErr := p.cleanupAfterDestroy(ctx, identity); cleanupErr != nil {
				return result, cleanupErr
			}
		}
		return result, nil
	}
	result, err := p.base.Reconcile(ctx, operationID, identity, kind, providerTaskID)
	if err != nil {
		return result, err
	}
	if kind == "destroy" && result.TerraformEvidence != nil && result.TerraformEvidence.Outcome == "succeeded" {
		if cleanupErr := p.cleanupAfterDestroy(ctx, identity); cleanupErr != nil {
			return result, cleanupErr
		}
	}
	return result, nil
}

func openControllerStack(ctx context.Context, _ github.SessionConfig, st *store.Store, cfg controllerConfig) (*controllerStack, error) {
	if err := ensurePrivateDirectory(cfg.RuntimeDirectory); err != nil {
		return nil, fmt.Errorf("prepare controller runtime directory: %w", err)
	}
	sshKeyDir := filepath.Join(cfg.RuntimeDirectory, "ssh-keys")
	if err := ensurePrivateDirectory(sshKeyDir); err != nil {
		return nil, fmt.Errorf("prepare controller directory %s: %w", sshKeyDir, err)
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
	if rt.InstanceAllowed == nil || rt.PrepareGuestSSH == nil {
		return nil, errors.New("provider did not supply required instance and SSH lifecycle hooks")
	}
	if rt.DirectProvision {
		if rt.SetReservationSSHPublicKey == nil {
			return nil, errors.New("direct-provision driver did not supply reservation SSH key handoff")
		}
	} else {
		if rt.Network.Present == nil || rt.Network.Up == nil || rt.Network.Down == nil {
			return nil, errors.New("provider did not supply a complete runner network lifecycle")
		}
		if rt.BuildTerraformVariables == nil || rt.VerifyTerraformStateResource == nil {
			return nil, errors.New("provider did not supply required lifecycle hooks")
		}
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
	sshKeys, err := provision.NewSSHAccessStore(sshKeyDir)
	if err != nil {
		return nil, fmt.Errorf("open reservation SSH key store: %w", err)
	}
	observer := &labRunnerObserver{
		inner:       client,
		networkName: cfg.topology.Network,
		network:     rt.Network,
		active:      make(map[string]string),
	}
	var provisioner *labNetworkProvisioner
	if rt.DirectProvision {
		provisioner = &labNetworkProvisioner{
			direct:          client,
			observer:        observer,
			keys:            sshKeys,
			instanceAllowed: rt.InstanceAllowed,
			setSSHPublicKey: rt.SetReservationSSHPublicKey,
		}
	} else {
		stateDir := filepath.Join(cfg.RuntimeDirectory, "terraform-state")
		pluginDir := filepath.Join(cfg.RuntimeDirectory, "provider-cache")
		for _, dir := range []string{stateDir, pluginDir} {
			if err := ensurePrivateDirectory(dir); err != nil {
				return nil, fmt.Errorf("prepare controller directory %s: %w", dir, err)
			}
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
		profiles := buildRunnerProfiles(cfg)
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
		provisioner = &labNetworkProvisioner{base: tfProv, observer: observer, keys: sshKeys}
	}
	keepGather = true
	return &controllerStack{
		client:          client,
		sshKeys:         sshKeys,
		observer:        observer,
		provisioner:     provisioner,
		templateDigest:  tpl.ConfigDigest,
		prepareGuestSSH: rt.PrepareGuestSSH,
		checkBudget:     rt.CheckBudget,
		availableSlots:  rt.AvailableSlots,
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
		return fmt.Errorf("ra8-ci github listen requires %s", envControllerConfigFile)
	}
	ctrlCfg, err := loadControllerConfig(ctrlPath)
	if err != nil {
		return err
	}
	maxConcurrentVMs, err := parseMaxConcurrentVMs()
	if err != nil {
		return err
	}
	reapInterval, err := parseReapInterval()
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
		return errors.New("ra8-ci github listen requires RA8_CI_DATABASE_URL")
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
	if maxConcurrentVMs > 0 && ctrlCfg.Provider != "azure" && ctrlCfg.Provider != "gcp" {
		if err := st.SetMaxActiveRunnerVMs(maxConcurrentVMs); err != nil {
			return err
		}
	}
	repoSlug := sessionCfg.Owner + "/" + ctrlCfg.Policy.Repository
	inbox, err := github.NewStoreInboxForRepository(st, repoSlug, sessionCfg.ScaleSetID)
	if err != nil {
		return err
	}
	deps := listenRuntimeDeps{
		sessionCfg:       sessionCfg,
		st:               st,
		metadata:         metadata,
		inbox:            inbox,
		manifest:         manifest,
		taskCatalog:      taskCatalog,
		maxConcurrentVMs: maxConcurrentVMs,
		reapInterval:     reapInterval,
	}
	return runControllerWithFailover(ctx, ctrlPath, ctrlCfg, sessionCfg.ScaleSetID, out, defaultFailoverDeps(deps))
}

func applyControllerLimits(sessionCfg github.SessionConfig, deps listenRuntimeDeps, ctrlCfg controllerConfig, lookup func(string) string) (github.SessionConfig, listenRuntimeDeps, error) {
	if ctrlCfg.MaxRunners > 0 {
		sessionCfg.MaxRunners = ctrlCfg.MaxRunners
		if err := validateReapSessionConfig(sessionCfg, lookup); err != nil {
			return sessionCfg, deps, err
		}
	}
	if ctrlCfg.MaxConcurrentVMs > 0 {
		deps.maxConcurrentVMs = ctrlCfg.MaxConcurrentVMs
	}
	return sessionCfg, deps, nil
}

func runSingleControllerSession(
	ctx context.Context,
	deps listenRuntimeDeps,
	ctrlCfg controllerConfig,
	monitor *controllerMonitor,
	encodeEvent func(any),
) error {
	sessionCfg, deps, err := applyControllerLimits(deps.sessionCfg, deps, ctrlCfg, envnames.GetVariable)
	if err != nil {
		return err
	}
	st := deps.st
	// For Azure-primary controllers, azure.Client already enforces live regional
	// vCPU quota across all scale sets and per-scale-set MaxConcurrentVMs, while
	// Proxmox overflow slots are bounded by allowed_vmids. Applying a per-scale-set
	// max_concurrent_vms (e.g. 3 for Windows) to the global (provider, location)
	// SQL cap would starve Windows whenever Linux scale sets hold >=3 VMs.
	if ctrlCfg.Provider == "azure" || ctrlCfg.Provider == "gcp" {
		_ = st.SetMaxActiveRunnerVMs(0)
	} else if deps.maxConcurrentVMs > 0 {
		if err := st.SetMaxActiveRunnerVMs(deps.maxConcurrentVMs); err != nil {
			return err
		}
	}
	repoSlug := sessionCfg.Owner + "/" + ctrlCfg.Policy.Repository
	policy, err := ctrlCfg.Policy.newPolicy(sessionCfg.Owner)
	if err != nil {
		return err
	}
	policy.SetPullRequestBaseResolver(deps.metadata.ResolvePullRequestBaseBranch)
	var hilAllowedRefs []string
	if ctrlCfg.HILArtifactUpload != nil {
		hilAllowedRefs = ctrlCfg.HILArtifactUpload.AllowedWorkflowRefs
	}
	stack, err := openControllerStack(ctx, sessionCfg, st, ctrlCfg)
	if err != nil {
		return err
	}
	defer stack.Close()

	primaryAvailableSlots := wrapCloudAvailableSlots(ctrlCfg, func(callCtx context.Context) (store.CloudSpendSummary, error) {
		return st.CloudSpendSummary(callCtx, time.Time{})
	}, stack.availableSlots, encodeEvent)

	type loadedOverflowTier struct {
		cfg      controllerConfig
		stack    *controllerStack
		slots    int
		priority int
		handler  *scaler.Handler
	}
	var overflowTiers []*loadedOverflowTier
	fallbackSpecs := ctrlCfg.resolvedFallbackTiers()
	if len(fallbackSpecs) > 0 {
		primaryCap := len(ctrlCfg.topology.InstanceIDs)
		if ctrlCfg.MaxConcurrentVMs > 0 && ctrlCfg.MaxConcurrentVMs < primaryCap {
			primaryCap = ctrlCfg.MaxConcurrentVMs
		}
		if deps.maxConcurrentVMs > 0 && deps.maxConcurrentVMs < primaryCap {
			primaryCap = deps.maxConcurrentVMs
		}
		primaryProv := ctrlCfg.Provider
		primaryLoc := ctrlCfg.topology.Location
		if primaryAvailableSlots == nil {
			primaryAvailableSlots = func(callCtx context.Context) (int, error) {
				return countAvailableOverflowSlots(callCtx, stack, ctrlCfg, primaryCap, st, primaryProv, primaryLoc)
			}
		} else if primaryCap > 0 && st != nil {
			primaryScaleSetID := int64(sessionCfg.ScaleSetID)
			primaryAvailableSlots = boundPrimaryAvailableSlots(primaryCap, func(callCtx context.Context) (int, error) {
				return st.CountActiveRunnerVMsForRepoScaleSetProvider(callCtx, repoSlug, primaryScaleSetID, primaryProv)
			}, primaryAvailableSlots)
		}
	}
	if len(fallbackSpecs) > 0 && primaryAvailableSlots != nil {
		for idx, spec := range fallbackSpecs {
			loaded, loadErr := loadControllerConfig(spec.ConfigFile)
			if loadErr != nil {
				encodeEvent(map[string]any{
					"event":       "overflow_init_skipped",
					"config_file": spec.ConfigFile,
					"tier":        idx + 1,
					"error":       loadErr.Error(),
				})
				continue
			}
			if spec.MaxConcurrentVMs > 0 && (loaded.MaxConcurrentVMs == 0 || spec.MaxConcurrentVMs < loaded.MaxConcurrentVMs) {
				loaded.MaxConcurrentVMs = spec.MaxConcurrentVMs
			}
			ovStack, ovErr := openControllerStack(ctx, sessionCfg, st, loaded)
			if ovErr != nil {
				encodeEvent(map[string]any{
					"event":    "overflow_init_skipped",
					"provider": loaded.Provider,
					"tier":     idx + 1,
					"error":    ovErr.Error(),
				})
				continue
			}
			ovSlots := len(loaded.topology.InstanceIDs)
			if loaded.MaxConcurrentVMs > 0 && loaded.MaxConcurrentVMs < ovSlots {
				ovSlots = loaded.MaxConcurrentVMs
			}
			prio := spec.Priority
			if prio <= 0 {
				prio = idx + 1
			}
			ovStackToClose := ovStack
			defer ovStackToClose.Close()
			sessionCfg.MaxRunners += ovSlots
			overflowTiers = append(overflowTiers, &loadedOverflowTier{
				cfg:      loaded,
				stack:    ovStack,
				slots:    ovSlots,
				priority: prio,
			})
		}
	}

	var (
		lifecycleMu   sync.RWMutex
		activeSession *github.Session
		activeHandler *scaler.Handler
		reapWake      = make(chan struct{}, 1)
	)
	wakeReaper := func() {
		select {
		case reapWake <- struct{}{}:
		default:
		}
	}
	var demandRegistry *demand.Registry
	if st != nil {
		demandRegistry, err = buildDemandRegistry(st.DemandSource(), ctrlCfg.DemandAdapters)
		if err != nil {
			return err
		}
	} else if slices.Contains(ctrlCfg.DemandAdapters, demand.ScaleSetAdapter) {
		return fmt.Errorf("demand adapter %q requires a database store", demand.ScaleSetAdapter)
	}
	controllerSession, err := github.OpenControllerWithHandlerFactory(ctx, sessionCfg, deps.inbox, policy,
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
				catalogManifest: deps.manifest,
				catalogDigest:   deps.taskCatalog.Digest(),
			}
			handler, err := scaler.NewHandler(scaler.Options{
				Actor:                   ctrlCfg.Actor,
				ScaleSetID:              int64(sessionCfg.ScaleSetID),
				Repository:              repoSlug,
				Provider:                ctrlCfg.Provider,
				InstanceIDs:             ctrlCfg.topology.InstanceIDs,
				InstanceNames:           ctrlCfg.instanceNames,
				RunnerNames:             ctrlCfg.runnerNames,
				Location:                ctrlCfg.topology.Location,
				Scope:                   ctrlCfg.topology.Scope,
				Storage:                 ctrlCfg.topology.Storage,
				TemplateID:              ctrlCfg.topology.TemplateID,
				TemplateName:            ctrlCfg.topology.TemplateName,
				TemplateDigest:          stack.templateDigest,
				CleanupApprovalID:       ctrlCfg.CleanupApprovalID,
				UnclaimedLease:          time.Duration(ctrlCfg.UnclaimedLeaseSeconds) * time.Second,
				PostBootIdleTimeout:     time.Duration(ctrlCfg.PostBootIdleTimeoutSeconds) * time.Second,
				HILAllowedWorkflowRefs:  hilAllowedRefs,
				OnUnclaimedExpired:      wakeReaper,
				MaxCloudVMs:             ctrlCfg.MaxCloudVMs,
				HourlyCostUSD:           ctrlCfg.HourlyCostUSD,
				DailySpendCapUSD:        ctrlCfg.DailySpendCapUSD,
				MonthlySpendCapUSD:      ctrlCfg.MonthlySpendCapUSD,
				OnCloudGuardrailBlocked: func(ev map[string]any) { encodeEvent(ev) },
				OnBranchIsolationEvent:  func(ev map[string]any) { encodeEvent(ev) },
				OnTerraformQuarantined:  func(ev map[string]any) { encodeEvent(ev) },
			}, st, stack.provisioner, deps.metadata, bootstrapper, runnerObserver, policy)
			if err != nil {
				return nil, err
			}
			activeSession = session
			activeHandler = handler
			if len(overflowTiers) > 0 {
				scaleSetID := int64(sessionCfg.ScaleSetID)
				hybridTiers := make([]*overflowTier, 0, len(overflowTiers))
				for _, tier := range overflowTiers {
					ovCfg := tier.cfg
					ovStack := tier.stack
					ovObserver, err := scaler.NewGitHubRunnerObserver(scaleSetID, ovCfg.instanceNames, ovCfg.runnerNames, session)
					if err != nil {
						return nil, err
					}
					ovBootstrapper := &sshGuestBootstrapper{
						cfg:             ovCfg,
						keys:            ovStack.sshKeys,
						store:           st,
						session:         session,
						prepareGuestSSH: ovStack.prepareGuestSSH,
						catalogManifest: deps.manifest,
						catalogDigest:   deps.taskCatalog.Digest(),
					}
					var ovHILRefs []string
					if ovCfg.HILArtifactUpload != nil {
						ovHILRefs = ovCfg.HILArtifactUpload.AllowedWorkflowRefs
					}
					ovPolicy, err := ovCfg.Policy.newPolicy(sessionCfg.Owner)
					if err != nil {
						return nil, err
					}
					ovPolicy.SetPullRequestBaseResolver(deps.metadata.ResolvePullRequestBaseBranch)
					ovHandler, err := scaler.NewHandler(scaler.Options{
						Actor:                  ovCfg.Actor,
						ScaleSetID:             scaleSetID,
						Repository:             repoSlug,
						Provider:               ovCfg.Provider,
						InstanceIDs:            ovCfg.topology.InstanceIDs,
						InstanceNames:          ovCfg.instanceNames,
						RunnerNames:            ovCfg.runnerNames,
						Location:               ovCfg.topology.Location,
						Scope:                  ovCfg.topology.Scope,
						Storage:                ovCfg.topology.Storage,
						TemplateID:             ovCfg.topology.TemplateID,
						TemplateName:           ovCfg.topology.TemplateName,
						TemplateDigest:         ovStack.templateDigest,
						CleanupApprovalID:      ovCfg.CleanupApprovalID,
						UnclaimedLease:         time.Duration(ovCfg.UnclaimedLeaseSeconds) * time.Second,
						PostBootIdleTimeout:    time.Duration(ovCfg.PostBootIdleTimeoutSeconds) * time.Second,
						HILAllowedWorkflowRefs: ovHILRefs,
						OnUnclaimedExpired:     wakeReaper,
						OnBranchIsolationEvent: func(ev map[string]any) { encodeEvent(ev) },
						OnTerraformQuarantined: func(ev map[string]any) { encodeEvent(ev) },
					}, st, ovStack.provisioner, deps.metadata, ovBootstrapper, ovObserver, ovPolicy)
					if err != nil {
						return nil, err
					}
					tier.handler = ovHandler
					ovProv := ovCfg.Provider
					ovLoc := ovCfg.topology.Location
					ovCap := tier.slots
					ovStackRef := ovStack
					ovCfgRef := ovCfg
					var eligibleFn func(github.Job) bool
					if len(hilAllowedRefs) > 0 && len(ovHILRefs) == 0 {
						blockedHILRefs := append([]string(nil), hilAllowedRefs...)
						eligibleFn = func(job github.Job) bool {
							return job.WorkflowRef == "" || !slices.Contains(blockedHILRefs, job.WorkflowRef)
						}
					}
					hybridTiers = append(hybridTiers, &overflowTier{
						provider: ovProv,
						priority: tier.priority,
						slots:    ovCap,
						handler:  ovHandler,
						parallel: providerSupportsParallel(ovProv),
						eligible: eligibleFn,
						availableSlots: func(callCtx context.Context) (int, error) {
							return countAvailableOverflowSlots(callCtx, ovStackRef, ovCfgRef, ovCap, st, ovProv, ovLoc)
						},
					})
				}
				leaseSeconds := make([]int, 0, 1+len(overflowTiers))
				leaseSeconds = append(leaseSeconds, ctrlCfg.UnclaimedLeaseSeconds)
				for _, tier := range overflowTiers {
					if tier != nil {
						leaseSeconds = append(leaseSeconds, tier.cfg.UnclaimedLeaseSeconds)
					}
				}
				var checkBranchConflict func(context.Context, github.Job) error
				if st != nil {
					checkBranchConflict = newHybridBranchConflictChecker(
						st,
						hilAllowedRefs,
						repoSlug,
						scaleSetID,
						maxBranchIsolationAge(leaseSeconds...),
						nil,
						encodeEvent,
						wakeReaper,
					)
				}
				return &hybridControllerHandler{
					mu:              &lifecycleMu,
					primaryProvider: ctrlCfg.Provider,
					primary:         handler,
					overflowTiers:   hybridTiers,
					lookupExistingProvider: func(callCtx context.Context, job github.Job) (string, bool, error) {
						vm, lookupErr := st.GetRunnerVMByRepoJob(callCtx, repoSlug, scaleSetID, job.JobID)
						if errors.Is(lookupErr, store.ErrNotFound) {
							return "", false, nil
						}
						if lookupErr != nil {
							return "", false, lookupErr
						}
						if vm.State == "released" && vm.ClaimedAt == nil {
							return "", false, nil
						}
						return vm.Provider, true, nil
					},
					reapFailedReservation: func(callCtx context.Context, prov string, job github.Job) error {
						vm, lookupErr := st.GetActiveRunnerVMByRepoJob(callCtx, repoSlug, scaleSetID, job.JobID)
						if errors.Is(lookupErr, store.ErrNotFound) {
							return nil
						}
						if lookupErr != nil {
							return lookupErr
						}
						if vm.Provider != prov {
							return nil
						}
						if store.UnclaimedReservation(vm) && !vm.UnknownOutcome {
							expireCtx, cancel := context.WithTimeout(context.WithoutCancel(callCtx), 10*time.Second)
							_, expired, expireErr := st.ExpireUnclaimedRunnerVM(expireCtx, ctrlCfg.Actor, vm.ID)
							cancel()
							if expireErr != nil {
								return expireErr
							}
							if expired {
								wakeReaper()
							}
						}
						return nil
					},
					hilAllowedRefs:        hilAllowedRefs,
					checkBranchConflict:   checkBranchConflict,
					primaryAvailableSlots: primaryAvailableSlots,
					primaryEligibleForJob: nightlyPrimaryEligibilityProbe(ctrlCfg, ctrlCfg.NightlyBudgetThresholdPercent, func(callCtx context.Context) (store.CloudSpendSummary, error) {
						return st.CloudSpendSummary(callCtx, time.Time{})
					}, stack.checkBudget, encodeEvent),
					encodeEvent: encodeEvent,
				}, nil
			}
			return &serializedControllerHandler{mu: &lifecycleMu, parallelProcess: providerSupportsParallel(ctrlCfg.Provider), inner: handler}, nil
		})
	if err != nil {
		return err
	}
	if err := wireControllerDemand(controllerSession, demandRegistry, deps.metadata, encodeEvent); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = activeSession.Close(closeCtx)
		cancel()
		return err
	}
	var reapFn func(context.Context) (scaler.UnclaimedReport, error)
	if deps.reapInterval > 0 || monitor != nil {
		tierCfgs := make([]*controllerConfig, 0, 1+len(overflowTiers))
		tierCfgs = append(tierCfgs, &ctrlCfg)
		for _, tier := range overflowTiers {
			if tier != nil {
				tierCfgs = append(tierCfgs, &tier.cfg)
			}
		}
		ownedRunnerNames := collectConfiguredRunnerNames(tierCfgs...)
		reaper, err := newControllerUnclaimedReaper(ctrlCfg.Actor, activeSession, activeHandler, st, ownedRunnerNames...)
		if err != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = activeSession.Close(closeCtx)
			cancel()
			return err
		}
		var ovReapers []*scaler.UnclaimedReaper
		for _, tier := range overflowTiers {
			if tier.handler == nil {
				continue
			}
			ovReaper, rErr := newControllerUnclaimedReaper(tier.cfg.Actor, activeSession, tier.handler, st, ownedRunnerNames...)
			if rErr != nil {
				closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = activeSession.Close(closeCtx)
				cancel()
				return rErr
			}
			ovReapers = append(ovReapers, ovReaper)
		}
		reapFn = func(callCtx context.Context) (scaler.UnclaimedReport, error) {
			rep, rErr := reaper.Reap(callCtx)
			for _, ovReaper := range ovReapers {
				ovRep, ovErr := ovReaper.Reap(callCtx)
				rep = mergeUnclaimedReports(rep, ovRep)
				rErr = errors.Join(rErr, ovErr)
			}
			return rep, rErr
		}
	}
	var draining, switched atomic.Bool
	provider := ctrlCfg.Provider
	location := ctrlCfg.topology.Location
	if deps.maxConcurrentVMs > 0 || monitor != nil || hasCloudGuardrailCaps(ctrlCfg) || len(overflowTiers) > 0 {
		globalCap := deps.maxConcurrentVMs
		scaleSetID := int64(sessionCfg.ScaleSetID)
		maxRunners := sessionCfg.MaxRunners
		controllerSession.SetCapacityFunc(func(callCtx context.Context) (int, error) {
			if draining.Load() {
				return 0, nil
			}
			myActive, err := st.CountActiveRunnerVMsForRepoScaleSet(callCtx, repoSlug, scaleSetID)
			if err != nil {
				return 0, err
			}
			var capNow int
			if primaryAvailableSlots != nil {
				avail, availErr := primaryAvailableSlots(callCtx)
				if availErr != nil {
					return 0, availErr
				}
				capNow = min(maxRunners, myActive+max(0, avail))
			} else if globalCap <= 0 {
				capNow = maxRunners
			} else {
				totalActive, err := st.CountActiveRunnerVMs(callCtx, provider, location)
				if err != nil {
					return 0, err
				}
				capNow = effectiveScaleSetCapacity(maxRunners, globalCap, totalActive, myActive)
			}
			for _, tier := range overflowTiers {
				if tier.slots <= 0 {
					continue
				}
				ovFree, ovErr := countAvailableOverflowSlots(callCtx, tier.stack, tier.cfg, tier.slots, st, tier.cfg.Provider, tier.cfg.topology.Location)
				if ovErr == nil && ovFree > 0 {
					capNow = min(maxRunners, capNow+ovFree)
				}
			}
			return capNow, nil
		})
	}
	demandAdapters := demand.DefaultAdapters()
	if demandRegistry != nil {
		demandAdapters = demandRegistry.Adapters()
	}
	listening := map[string]any{
		"status":          "listening",
		"provider":        ctrlCfg.Provider,
		"owner":           sessionCfg.Owner,
		"repository":      ctrlCfg.Policy.Repository,
		"scale_set_id":    sessionCfg.ScaleSetID,
		"max_runners":     sessionCfg.MaxRunners,
		"demand_adapters": demandAdapters,
	}
	if len(overflowTiers) > 0 {
		listening["overflow_provider"] = overflowTiers[0].cfg.Provider
		listening["overflow_slots"] = overflowTiers[0].slots
		tierSummaries := make([]map[string]any, 0, len(overflowTiers))
		for _, tier := range overflowTiers {
			tierSummaries = append(tierSummaries, map[string]any{
				"provider": tier.cfg.Provider,
				"priority": tier.priority,
				"slots":    tier.slots,
			})
		}
		listening["overflow_tiers"] = tierSummaries
	}
	if deps.maxConcurrentVMs > 0 {
		listening["max_concurrent_vms"] = deps.maxConcurrentVMs
	}
	if ctrlCfg.MaxCloudVMs > 0 {
		listening["max_cloud_vms"] = ctrlCfg.MaxCloudVMs
	}
	if ctrlCfg.HourlyCostUSD > 0 {
		listening["hourly_cost_usd"] = ctrlCfg.HourlyCostUSD
	}
	if ctrlCfg.DailySpendCapUSD > 0 {
		listening["daily_spend_cap_usd"] = ctrlCfg.DailySpendCapUSD
	}
	if ctrlCfg.MonthlySpendCapUSD > 0 {
		listening["monthly_spend_cap_usd"] = ctrlCfg.MonthlySpendCapUSD
	}
	if deps.reapInterval > 0 {
		listening["reap_interval"] = deps.reapInterval.String()
	}
	encodeEvent(listening)

	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	var monitorWG sync.WaitGroup
	if monitor != nil && monitor.interval > 0 && monitor.check != nil {
		monitorWG.Add(1)
		go func() {
			defer monitorWG.Done()
			runMonitorLoop(sessionCtx, cancelSession, monitor, &draining, &switched, func(c context.Context) (int, error) {
				return st.CountActiveRunnerVMs(c, provider, location)
			})
		}()
	}
	var overflowBudgetChecks []overflowBudgetCheck
	for _, tier := range overflowTiers {
		if tier != nil && tier.stack != nil && tier.stack.checkBudget != nil {
			overflowBudgetChecks = append(overflowBudgetChecks, overflowBudgetCheck{
				provider: tier.cfg.Provider,
				check:    tier.stack.checkBudget,
			})
		}
	}
	overflowRefreshInterval := defaultBudgetCheckInterval
	if monitor != nil && monitor.interval > 0 {
		overflowRefreshInterval = monitor.interval
	}
	startOverflowBudgetRefresher(sessionCtx, &monitorWG, overflowRefreshInterval, overflowBudgetChecks, encodeEvent)

	reapReporter := func(report scaler.UnclaimedReport, reapErr error) {
		if reapErr != nil && ctx.Err() != nil && isOnlyContextCanceled(reapErr) {
			return
		}
		if payload, ok := formatReapUnclaimedEvent(sessionCfg.ScaleSetID, report, reapErr); ok {
			encodeEvent(payload)
		}
	}
	runErr := runControllerWithReap(sessionCtx, controllerSession, &lifecycleMu, deps.reapInterval, defaultReapPassTimeout, reapWake, reapFn, reapReporter)
	cancelSession()
	monitorWG.Wait()

	if (switched.Load() || isFailoverTriggerError(runErr)) && ctx.Err() == nil {
		if reapFn != nil {
			drainCtx, drainCancel := context.WithTimeout(context.Background(), 30*time.Second)
			runOneUnclaimedReapPass(drainCtx, &lifecycleMu, 30*time.Second, reapFn, reapReporter)
			drainCancel()
		}
		if switched.Load() {
			return errControllerSwitch
		}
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
		return 0, fmt.Errorf("RA8_CI_MAX_CONCURRENT_VMS must be an integer between 0 and 1000, got %q", raw)
	}
	return n, nil
}

func effectiveScaleSetCapacity(maxRunners, globalCap, totalActive, myActive int) int {
	return min(maxRunners, max(myActive, max(0, globalCap-max(0, totalActive-myActive))))
}

func countAvailableOverflowSlots(
	ctx context.Context,
	ovStack *controllerStack,
	ovCfg controllerConfig,
	ovCap int,
	st *store.Store,
	ovProv, ovLoc string,
) (int, error) {
	if ovCap <= 0 {
		return 0, nil
	}
	dbFree := ovCap
	if st != nil {
		active, err := st.CountActiveRunnerVMs(ctx, ovProv, ovLoc)
		if err != nil {
			return 0, err
		}
		dbFree = max(0, ovCap-active)
		if dbFree == 0 {
			return 0, nil
		}
	}
	if ovStack != nil && ovStack.availableSlots != nil {
		avail, err := ovStack.availableSlots(ctx)
		if err != nil {
			return 0, err
		}
		return min(dbFree, max(0, avail)), nil
	}
	if ovStack != nil && ovStack.client != nil && len(ovCfg.topology.InstanceIDs) > 0 {
		occupied, err := ovStack.client.OccupiedInstances(ctx)
		if err == nil {
			busy := make(map[string]struct{}, len(occupied))
			for _, id := range occupied {
				busy[id] = struct{}{}
			}
			free := 0
			for _, id := range ovCfg.topology.InstanceIDs {
				if _, used := busy[id]; !used {
					free++
				}
			}
			return min(dbFree, free), nil
		}
	}
	return dbFree, nil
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

const (
	defaultReapInterval    = 2 * time.Minute
	minReapInterval        = 10 * time.Second
	maxReapInterval        = 24 * time.Hour
	defaultReapPassTimeout = 20 * time.Minute
)

// serializedControllerHandler serializes scaler lifecycle callbacks against
// periodic unclaimed-runner reaping so message handling and reaping never
// race on Terraform state, provider calls, or reservation rows.
type serializedControllerHandler struct {
	mu              *sync.RWMutex
	parallelProcess bool
	inner           github.Handler
}

func (h *serializedControllerHandler) Process(ctx context.Context, message github.Message) error {
	if h.parallelProcess {
		h.mu.RLock()
		defer h.mu.RUnlock()
	} else {
		h.mu.Lock()
		defer h.mu.Unlock()
	}
	return h.inner.Process(ctx, message)
}

func (h *serializedControllerHandler) Reconcile(ctx context.Context, stats github.Statistics) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.inner.Reconcile(ctx, stats)
}

type controllerRunner interface {
	Run(context.Context) error
}

func newControllerUnclaimedReaper(actor string, session *github.Session, handler *scaler.Handler, st *store.Store, ownedRunnerNames ...string) (*scaler.UnclaimedReaper, error) {
	if session == nil || handler == nil || st == nil {
		return nil, errors.New("controller unclaimed reaper requires session, handler, and store")
	}
	revoker, err := github.NewRegistrationRevoker(session, github.WithOwnedRunnerNames(ownedRunnerNames...))
	if err != nil {
		return nil, err
	}
	destroyer, err := handler.UnclaimedDestroyer(revoker)
	if err != nil {
		return nil, err
	}
	leaseGuard, err := scaler.NewUnclaimedLeaseGuard(st)
	if err != nil {
		return nil, err
	}
	revocation, err := scaler.NewUnclaimedRevocation(actor, revoker, destroyer, leaseGuard, st)
	if err != nil {
		return nil, err
	}
	return handler.UnclaimedReaper(revocation)
}

func runControllerWithReap(
	ctx context.Context,
	runner controllerRunner,
	mu *sync.RWMutex,
	interval time.Duration,
	passTimeout time.Duration,
	wake <-chan struct{},
	reap func(context.Context) (scaler.UnclaimedReport, error),
	onReport func(scaler.UnclaimedReport, error),
) error {
	if ctx == nil || runner == nil {
		return errors.New("controller runner requires a context and runner")
	}
	var (
		reapCancel context.CancelFunc
		reapWG     sync.WaitGroup
	)
	if interval > 0 && mu != nil && reap != nil {
		var reapCtx context.Context
		reapCtx, reapCancel = context.WithCancel(ctx)
		reapWG.Add(1)
		go func() {
			defer reapWG.Done()
			runPeriodicUnclaimedReap(reapCtx, mu, interval, passTimeout, wake, reap, onReport)
		}()
	}
	runErr := runner.Run(ctx)
	if reapCancel != nil {
		reapCancel()
		reapWG.Wait()
	}
	return runErr
}

func runOneUnclaimedReapPass(
	ctx context.Context,
	mu *sync.RWMutex,
	passTimeout time.Duration,
	reap func(context.Context) (scaler.UnclaimedReport, error),
	onReport func(scaler.UnclaimedReport, error),
) {
	if ctx.Err() != nil {
		return
	}
	mu.Lock()
	if ctx.Err() != nil {
		mu.Unlock()
		return
	}
	passCtx := ctx
	var cancel context.CancelFunc
	if passTimeout > 0 {
		passCtx, cancel = context.WithTimeout(ctx, passTimeout)
	}
	report, err := reap(passCtx)
	if cancel != nil {
		cancel()
	}
	mu.Unlock()
	if onReport != nil {
		onReport(report, err)
	}
}

func runPeriodicUnclaimedReap(
	ctx context.Context,
	mu *sync.RWMutex,
	interval time.Duration,
	passTimeout time.Duration,
	wake <-chan struct{},
	reap func(context.Context) (scaler.UnclaimedReport, error),
	onReport func(scaler.UnclaimedReport, error),
) {
	if ctx == nil || mu == nil || interval <= 0 || reap == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOneUnclaimedReapPass(ctx, mu, passTimeout, reap, onReport)
		case _, ok := <-wake:
			if !ok {
				wake = nil
				continue
			}
			runOneUnclaimedReapPass(ctx, mu, passTimeout, reap, onReport)
		}
	}
}

func formatReapUnclaimedEvent(scaleSetID int, report scaler.UnclaimedReport, err error) (map[string]any, bool) {
	if err == nil && report.Scanned == 0 && report.Reaped == 0 && report.Claimed == 0 && report.Partial == 0 {
		return nil, false
	}
	event := map[string]any{
		"status":       "reap_unclaimed",
		"scale_set_id": scaleSetID,
		"scanned":      report.Scanned,
		"reaped":       report.Reaped,
		"claimed":      report.Claimed,
		"partial":      report.Partial,
	}
	if len(report.Steps) > 0 {
		event["steps"] = report.Steps
	}
	if err != nil {
		event["error"] = err.Error()
	}
	return event, true
}

func parseReapInterval() (time.Duration, error) {
	raw := strings.TrimSpace(envnames.Get("REAP_INTERVAL"))
	if raw == "" {
		return defaultReapInterval, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("RA8_CI_REAP_INTERVAL must be 0 or a duration between %s and %s, got %q", minReapInterval, maxReapInterval, raw)
	}
	if d == 0 {
		return 0, nil
	}
	if d < minReapInterval || d > maxReapInterval {
		return 0, fmt.Errorf("RA8_CI_REAP_INTERVAL must be 0 or between %s and %s, got %q", minReapInterval, maxReapInterval, raw)
	}
	return d, nil
}

const defaultOverflowBudgetCheckTimeout = 30 * time.Second

type overflowBudgetCheck struct {
	provider string
	check    func(context.Context) (labsupply.BudgetSnapshot, error)
}

func startOverflowBudgetRefresher(
	ctx context.Context,
	wg *sync.WaitGroup,
	interval time.Duration,
	checks []overflowBudgetCheck,
	encodeEvent func(any),
) {
	active := make([]overflowBudgetCheck, 0, len(checks))
	for _, entry := range checks {
		if entry.check != nil {
			active = append(active, entry)
		}
	}
	if len(active) == 0 {
		return
	}
	if interval <= 0 {
		interval = defaultBudgetCheckInterval
	}
	failures := make([]int, len(active))
	refreshAll := func() {
		for i, entry := range active {
			if ctx.Err() != nil {
				return
			}
			callCtx, cancel := context.WithTimeout(ctx, defaultOverflowBudgetCheckTimeout)
			_, err := entry.check(callCtx)
			cancel()
			if err != nil {
				if ctx.Err() != nil && errors.Is(err, context.Canceled) {
					return
				}
				failures[i]++
				if encodeEvent != nil {
					encodeEvent(map[string]any{
						"event":                "overflow_budget_refresh_error",
						"provider":             entry.provider,
						"consecutive_failures": failures[i],
						"error":                err.Error(),
					})
				}
				continue
			}
			if failures[i] > 0 {
				if encodeEvent != nil {
					encodeEvent(map[string]any{
						"event":                "overflow_budget_recovered",
						"provider":             entry.provider,
						"consecutive_failures": failures[i],
					})
				}
				failures[i] = 0
			}
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		refreshAll()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refreshAll()
			}
		}
	}()
}

func maxBranchIsolationAge(leaseSeconds ...int) time.Duration {
	var maxAge time.Duration
	for _, secs := range leaseSeconds {
		if d := time.Duration(secs) * time.Second; d > maxAge {
			maxAge = d
		}
	}
	if maxAge <= 0 {
		return scaler.DefaultBranchIsolationMaxAge
	}
	return maxAge
}

func newHybridBranchConflictChecker(
	lister scaler.UnclaimedRunnerVMLister,
	hilAllowedRefs []string,
	repoSlug string,
	scaleSetID int64,
	maxAge time.Duration,
	now func() time.Time,
	encodeEvent func(any),
	wakeReaper func(),
) func(context.Context, github.Job) error {
	if len(hilAllowedRefs) == 0 || lister == nil {
		return nil
	}
	allowedRefs := append([]string(nil), hilAllowedRefs...)
	var emit func(map[string]any)
	if encodeEvent != nil {
		emit = func(ev map[string]any) { encodeEvent(ev) }
	}
	var onStaleReapable func(store.RunnerVM)
	if wakeReaper != nil {
		onStaleReapable = func(store.RunnerVM) { wakeReaper() }
	}
	return func(callCtx context.Context, job github.Job) error {
		return scaler.CheckBranchIsolation(callCtx, lister, scaler.BranchIsolationCheckConfig{
			AllowedWorkflowRefs: allowedRefs,
			Repository:          repoSlug,
			ScaleSetID:          scaleSetID,
			MaxAge:              maxAge,
			Now:                 now,
			EmitEvent:           emit,
			OnStaleReapable:     onStaleReapable,
		}, job)
	}
}
