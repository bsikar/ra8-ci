// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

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
	reapOrphans     func(context.Context, time.Duration) (any, error)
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
		reapOrphans:     rt.ReapOrphans,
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
