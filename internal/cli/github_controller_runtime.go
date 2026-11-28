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
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"benchci/internal/catalog"
	"benchci/internal/envnames"
	"benchci/internal/github"
	"benchci/internal/provision"
	"benchci/internal/scaler"
	"benchci/internal/store"
	"benchci/labsupply"
	"benchci/privatefile"
	"benchci/scaleset"
)

type controllerStack struct {
	pveClient      scaleset.Controller
	sshKeys        *provision.SSHAccessStore
	observer       *labRunnerObserver
	provisioner    *labNetworkProvisioner
	templateDigest string
	closeGather    func()
}

func (s *controllerStack) Close() {
	if s != nil && s.closeGather != nil {
		s.closeGather()
	}
}

type labRunnerObserver struct {
	inner   scaleset.Controller
	bridge  string
	network labsupply.NetworkLifecycle
	mu      sync.Mutex
	active  map[int]string
}

func (o *labRunnerObserver) setActive(vmid int, runID string) {
	if o == nil || vmid == 0 || runID == "" {
		return
	}
	o.mu.Lock()
	o.active[vmid] = runID
	o.mu.Unlock()
}

func (o *labRunnerObserver) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	return o.inner.Get(ctx, identity)
}

func (o *labRunnerObserver) ClearInheritedProtection(ctx context.Context, identity scaleset.Identity) error {
	return o.inner.ClearInheritedProtection(ctx, identity)
}

func (o *labRunnerObserver) GetTemplate(ctx context.Context, vmid int) (scaleset.Template, error) {
	return o.inner.GetTemplate(ctx, vmid)
}

func (o *labRunnerObserver) BridgePresent(ctx context.Context, name string) (bool, error) {
	present, err := o.inner.BridgePresent(ctx, name)
	if err != nil || present || name != o.bridge {
		return present, err
	}
	type pair struct {
		vmid  int
		runID string
	}
	o.mu.Lock()
	pairs := make([]pair, 0, len(o.active))
	for vmid, runID := range o.active {
		pairs = append(pairs, pair{vmid: vmid, runID: runID})
	}
	o.mu.Unlock()
	for _, entry := range pairs {
		active, checkErr := o.network.Present(ctx, entry.runID, entry.vmid)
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
	p.observer.setActive(identity.VMID, identity.RunID)
	return p.base.Get(ctx, identity)
}

func (p *labNetworkProvisioner) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	p.observer.setActive(spec.Target.VMID, spec.Target.RunID)
	if err := p.observer.network.Up(ctx, spec.Target.RunID, spec.Target.VMID); err != nil {
		return scaleset.Result{}, err
	}
	return p.base.Clone(ctx, action, spec)
}

func (p *labNetworkProvisioner) Start(ctx context.Context, action scaleset.Action, identity scaleset.Identity) (scaleset.Result, error) {
	p.observer.setActive(identity.VMID, identity.RunID)
	return p.base.Start(ctx, action, identity)
}

func (p *labNetworkProvisioner) Stop(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	p.observer.setActive(identity.VMID, identity.RunID)
	return p.base.Stop(ctx, action, identity, proof)
}

func (p *labNetworkProvisioner) Destroy(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	p.observer.setActive(identity.VMID, identity.RunID)
	result, err := p.base.Destroy(ctx, action, identity, proof)
	if err != nil {
		return result, err
	}
	if result.TerraformEvidence != nil && result.TerraformEvidence.Outcome == "succeeded" {
		if downErr := p.observer.network.Down(context.WithoutCancel(ctx), identity.RunID, identity.VMID); downErr != nil {
			return result, downErr
		}
		if keyErr := p.keys.Remove(identity.ReservationID); keyErr != nil {
			return result, keyErr
		}
	}
	return result, nil
}

func (p *labNetworkProvisioner) Reconcile(ctx context.Context, operationID string, identity scaleset.Identity, kind, providerTaskID string) (scaleset.Result, error) {
	p.observer.setActive(identity.VMID, identity.RunID)
	result, err := p.base.Reconcile(ctx, operationID, identity, kind, providerTaskID)
	if err != nil {
		return result, err
	}
	if kind == "destroy" && result.TerraformEvidence != nil && result.TerraformEvidence.Outcome == "succeeded" {
		if downErr := p.observer.network.Down(context.WithoutCancel(ctx), identity.RunID, identity.VMID); downErr != nil {
			return result, downErr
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
	if labsupply.Gather == nil {
		return nil, errors.New("no lab spec gatherer registered; the integration supplies it")
	}
	gathered, closeGather, err := labsupply.Gather(ctx, labsupply.GatherInput{
		RepositoryRoot:   cfg.RepositoryRoot,
		WrapperHome:      cfg.WrapperHome,
		RuntimeDirectory: cfg.RuntimeDirectory,
	})
	if err != nil {
		return nil, err
	}
	keepGather := false
	defer func() {
		if !keepGather && closeGather != nil {
			closeGather()
		}
	}()
	apiEndpoint, apiCAFile, tokenFile := gathered.Endpoint, gathered.CAFile, gathered.TokenFile

	layout := gathered.Terraform
	network := gathered.Network
	if network.Present == nil || network.Up == nil || network.Down == nil {
		return nil, errors.New("provider did not supply a complete runner network lifecycle")
	}

	if labsupply.New == nil {
		return nil, errors.New("no lab controller supplier registered; the integration supplies it")
	}
	pveClient, err := labsupply.New(ctx, labsupply.Spec{
		Endpoint:         apiEndpoint,
		CAFile:           apiCAFile,
		TokenFile:        tokenFile,
		Node:             cfg.Node,
		Pool:             cfg.Pool,
		Storage:          cfg.Storage,
		AllowedVMIDs:     cfg.VMIDs,
		TemplateVMIDs:    []int{cfg.TemplateVMID},
		Bridges:          []string{cfg.Bridge},
		OperationTimeout: 10 * time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("open lab scale-set controller: %w", err)
	}
	tpl, err := pveClient.GetTemplate(ctx, cfg.TemplateVMID)
	if err != nil {
		return nil, fmt.Errorf("read reviewed template %d: %w", cfg.TemplateVMID, err)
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
	tfRuntime, err := provision.OpenPinnedTerraformRuntime(ctx, provision.TerraformConfig{
		BinaryPath:           cfg.TerraformBinaryPath,
		BinarySHA256:         tfSHA,
		Version:              cfg.TerraformVersion,
		CommandWrapper:       layout.CommandWrapper,
		WrapperHome:          cfg.WrapperHome,
		EnvironmentDirectory: layout.EnvironmentDirectory,
		StateDirectory:       stateDir,
		PluginCacheDirectory: pluginDir,
		ProviderCAFile:       apiCAFile,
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
	profiles := buildLinuxRunnerProfiles(cfg)
	observer := &labRunnerObserver{
		inner:   pveClient,
		bridge:  cfg.Bridge,
		network: network,
		active:  make(map[int]string),
	}
	tfProv, err := provision.NewTerraformRunnerProvisioner(tfRuntime, st, observer, sshKeys, provision.TerraformRunnerConfig{
		Actor:                cfg.Actor,
		ProviderEndpoint:     apiEndpoint,
		OpenBaoAddress:       baoAddr,
		OpenBaoKVMount:       cfg.OpenBaoKVMount,
		OpenBaoSecretPath:    cfg.OpenBaoSecretPath,
		Profiles:             profiles,
		ModuleDirectory:      layout.ModuleDirectory,
		VMResourceType:       layout.VMResourceType,
		VMResourceName:       layout.VMResourceName,
		EndpointVariableName: layout.EndpointVariableName,
	})
	if err != nil {
		return nil, fmt.Errorf("construct Terraform runner provisioner: %w", err)
	}
	keepGather = true
	return &controllerStack{
		pveClient:      pveClient,
		sshKeys:        sshKeys,
		observer:       observer,
		provisioner:    &labNetworkProvisioner{base: tfProv, observer: observer, keys: sshKeys},
		templateDigest: tpl.ConfigDigest,
		closeGather:    closeGather,
	}, nil
}

func buildLinuxRunnerProfiles(cfg controllerConfig) map[int]provision.TerraformRunnerProfile {
	profiles := make(map[int]provision.TerraformRunnerProfile, len(cfg.runnerNetworks))
	for vmid, network := range cfg.runnerNetworks {
		profiles[vmid] = provision.TerraformRunnerProfile{
			VMName:       network.VMName,
			TemplateVMID: cfg.TemplateVMID,
			TemplateName: cfg.TemplateName,
			Node:         cfg.Node,
			Pool:         cfg.Pool,
			DatastoreID:  cfg.Storage,
			Bridge:       cfg.Bridge,
			Cores:        4,
			MemoryMB:     8192,
			IPv4Address:  network.IPv4Address,
			IPv4Gateway:  network.IPv4Gateway,
			UserName:     network.UserName,
		}
	}
	return profiles
}

func reserveLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("reserve loopback port: %w", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port, nil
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
	stateKey, err := loadTerraformStateKey(envnames.GetVariable(envTerraformStateKeyFile))
	if err != nil {
		return err
	}
	policy, err := github.NewPolicy(sessionCfg.Owner, ctrlCfg.Policy.Repository,
		ctrlCfg.Policy.WorkflowRefs, ctrlCfg.Policy.Events, ctrlCfg.Policy.JobNames, ctrlCfg.Policy.Labels)
	if err != nil {
		clear(stateKey)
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
	st, err := store.OpenWithTerraformStateKey(ctx, dsn, stateKey)
	clear(stateKey)
	if err != nil {
		return fmt.Errorf("open store for GitHub controller: %w", err)
	}
	defer st.Close()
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
			runnerObserver, err := scaler.NewGitHubRunnerObserver(int64(sessionCfg.ScaleSetID), ctrlCfg.runnerVMNames, session)
			if err != nil {
				return nil, err
			}
			bootstrapper := &sshGuestBootstrapper{
				cfg:             ctrlCfg,
				keys:            stack.sshKeys,
				store:           st,
				session:         session,
				catalogManifest: manifest,
				catalogDigest:   taskCatalog.Digest(),
			}
			return scaler.NewHandler(scaler.Options{
				Actor:             ctrlCfg.Actor,
				ScaleSetID:        int64(sessionCfg.ScaleSetID),
				VMIDs:             ctrlCfg.VMIDs,
				VMNames:           ctrlCfg.runnerVMNames,
				Node:              ctrlCfg.Node,
				Pool:              ctrlCfg.Pool,
				Storage:           ctrlCfg.Storage,
				TemplateVMID:      ctrlCfg.TemplateVMID,
				TemplateName:      ctrlCfg.TemplateName,
				TemplateDigest:    stack.templateDigest,
				CleanupApprovalID: ctrlCfg.CleanupApprovalID,
				UnclaimedLease:    time.Duration(ctrlCfg.UnclaimedLeaseSeconds) * time.Second,
			}, st, stack.provisioner, metadata, bootstrapper, runnerObserver, policy)
		})
	if err != nil {
		return err
	}
	_ = json.NewEncoder(out).Encode(map[string]any{
		"status":       "listening",
		"owner":        sessionCfg.Owner,
		"repository":   ctrlCfg.Policy.Repository,
		"scale_set_id": sessionCfg.ScaleSetID,
		"max_runners":  sessionCfg.MaxRunners,
	})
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
