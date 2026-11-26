// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"benchci/internal/catalog"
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
	closeProxy     func()
}

func (s *controllerStack) Close() {
	if s != nil && s.closeProxy != nil {
		s.closeProxy()
	}
}

type labRunnerObserver struct {
	inner          scaleset.Controller
	repositoryRoot string
	mu             sync.Mutex
	active         map[int]string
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

func (o *labRunnerObserver) OccupiedVMIDs(ctx context.Context) ([]int, error) {
	return o.inner.OccupiedVMIDs(ctx)
}

func (o *labRunnerObserver) BridgePresent(ctx context.Context, name string) (bool, error) {
	present, err := o.inner.BridgePresent(ctx, name)
	if err != nil || present || name != "vmbr19" {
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
		active, checkErr := checkLabRecipeBridge(ctx, o.repositoryRoot, entry.runID, entry.vmid)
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
	base           *provision.TerraformRunnerProvisioner
	observer       *labRunnerObserver
	keys           *provision.SSHAccessStore
	repositoryRoot string
}

var _ scaler.Provisioner = (*labNetworkProvisioner)(nil)

func (p *labNetworkProvisioner) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	p.observer.setActive(identity.VMID, identity.RunID)
	return p.base.Get(ctx, identity)
}

func (p *labNetworkProvisioner) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	p.observer.setActive(spec.Target.VMID, spec.Target.RunID)
	if err := ensureLabNetworkUp(ctx, p.repositoryRoot, spec.Target.RunID, spec.Target.VMID); err != nil {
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
		if downErr := ensureLabNetworkDown(context.WithoutCancel(ctx), p.repositoryRoot, identity.RunID, identity.VMID); downErr != nil {
			return result, downErr
		}
		if keyErr := p.keys.Remove(identity.ReservationID); keyErr != nil {
			return result, keyErr
		}
	}
	return result, nil
}

func (p *labNetworkProvisioner) Reconcile(ctx context.Context, operationID string, identity scaleset.Identity, kind, upid string) (scaleset.Result, error) {
	p.observer.setActive(identity.VMID, identity.RunID)
	result, err := p.base.Reconcile(ctx, operationID, identity, kind, upid)
	if err != nil {
		return result, err
	}
	if kind == "destroy" && result.TerraformEvidence != nil && result.TerraformEvidence.Outcome == "succeeded" {
		if downErr := ensureLabNetworkDown(context.WithoutCancel(ctx), p.repositoryRoot, identity.RunID, identity.VMID); downErr != nil {
			return result, downErr
		}
		if keyErr := p.keys.Remove(identity.ReservationID); keyErr != nil {
			return result, keyErr
		}
	}
	return result, nil
}

func checkLabRecipeBridge(ctx context.Context, repositoryRoot, runID string, vmid int) (bool, error) {
	policyPath := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest-policy.py")
	cmd := exec.CommandContext(ctx, "python3", policyPath, "--profile", "linux",
		"--vm-id", strconv.Itoa(vmid), "check-network", runID)
	output, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	message := strings.TrimSpace(string(output))
	if strings.Contains(message, "vmbr19 is not the active bridge owned by this recipe run") {
		return false, nil
	}
	return false, fmt.Errorf("verify temporary bridge vmbr19: %w: %s", err, message)
}

func runLabGuestNetworkAction(ctx context.Context, repositoryRoot, action, runID string, vmid int) (string, error) {
	script := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest.sh")
	cmd := exec.CommandContext(ctx, script, "network", action, runID)
	env := make([]string, 0, len(os.Environ())+5)
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		switch key {
		case "RA8_TOFU_GUEST_PROFILE", "RA8_TOFU_GUEST_VM_ID", "RA8_LAB_NODE",
			"RA8_LAB_NETWORK_APPROVED", "RA8_LAB_EGRESS_APPROVED":
			continue
		}
		env = append(env, item)
	}
	env = append(env,
		"RA8_TOFU_GUEST_PROFILE=linux",
		"RA8_TOFU_GUEST_VM_ID="+strconv.Itoa(vmid),
		"RA8_LAB_NODE=pve1",
		"RA8_LAB_NETWORK_APPROVED=1",
		"RA8_LAB_EGRESS_APPROVED=1",
	)
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func ensureLabNetworkUp(ctx context.Context, repositoryRoot, runID string, vmid int) error {
	present, err := checkLabRecipeBridge(ctx, repositoryRoot, runID, vmid)
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	out, err := runLabGuestNetworkAction(ctx, repositoryRoot, "up", runID, vmid)
	if err != nil {
		return fmt.Errorf("bring up temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
}

func ensureLabNetworkDown(ctx context.Context, repositoryRoot, runID string, vmid int) error {
	downCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	present, err := checkLabRecipeBridge(downCtx, repositoryRoot, runID, vmid)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	out, err := runLabGuestNetworkAction(downCtx, repositoryRoot, "down", runID, vmid)
	if err != nil {
		return fmt.Errorf("tear down temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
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
	apiEndpoint, apiCAFile, closeProxy, err := startProxmoxAPIProxy(ctx, cfg.RepositoryRoot, cfg.RuntimeDirectory)
	if err != nil {
		return nil, err
	}
	keepProxy := false
	defer func() {
		if !keepProxy && closeProxy != nil {
			closeProxy()
		}
	}()

	wrapperPath := filepath.Join(cfg.RepositoryRoot, "infra", "terraform", "run-with-openbao.sh")
	tokenDir, tokenFile, err := writeProxmoxTokenFile(ctx, wrapperPath, cfg.WrapperHome, cfg.RuntimeDirectory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tokenDir) }()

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
	_ = os.RemoveAll(tokenDir)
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
		CommandWrapper:       wrapperPath,
		WrapperHome:          cfg.WrapperHome,
		EnvironmentDirectory: filepath.Join(cfg.RepositoryRoot, "infra", "terraform", "environments", "ra8ci-runner"),
		StateDirectory:       stateDir,
		PluginCacheDirectory: pluginDir,
		ProxmoxCAFile:        apiCAFile,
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
		inner:          pveClient,
		repositoryRoot: cfg.RepositoryRoot,
		active:         make(map[int]string),
	}
	tfProv, err := provision.NewTerraformRunnerProvisioner(tfRuntime, st, observer, sshKeys, provision.TerraformRunnerConfig{
		Actor:             cfg.Actor,
		ProxmoxEndpoint:   apiEndpoint,
		OpenBaoAddress:    baoAddr,
		OpenBaoKVMount:    cfg.OpenBaoKVMount,
		OpenBaoSecretPath: cfg.OpenBaoSecretPath,
		Profiles:          profiles,
		ModuleDirectory:   filepath.Join(cfg.RepositoryRoot, "infra", "terraform", "modules", "ra8ci_ephemeral_runner"),
	})
	if err != nil {
		return nil, fmt.Errorf("construct Terraform runner provisioner: %w", err)
	}
	keepProxy = true
	return &controllerStack{
		pveClient:      pveClient,
		sshKeys:        sshKeys,
		observer:       observer,
		provisioner:    &labNetworkProvisioner{base: tfProv, observer: observer, keys: sshKeys, repositoryRoot: cfg.RepositoryRoot},
		templateDigest: tpl.ConfigDigest,
		closeProxy:     closeProxy,
	}, nil
}

func buildLinuxRunnerProfiles(cfg controllerConfig) map[int]provision.TerraformRunnerProfile {
	profiles := make(map[int]provision.TerraformRunnerProfile, 19)
	for vmid := 9020; vmid <= 9039; vmid++ {
		if vmid == windowsReservedID {
			continue
		}
		profiles[vmid] = provision.TerraformRunnerProfile{
			TemplateVMID: cfg.TemplateVMID,
			TemplateName: cfg.TemplateName,
			Node:         cfg.Node,
			Pool:         cfg.Pool,
			DatastoreID:  cfg.Storage,
			Bridge:       cfg.Bridge,
			Cores:        4,
			MemoryMB:     8192,
			IPv4Address:  fmt.Sprintf("10.250.19.%d/24", vmid-8990),
			IPv4Gateway:  "10.250.19.1",
			UserName:     "ra8ci",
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

func writePrivateBytes(path string, data []byte) error {
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := privatefile.RestrictFile(handle); err != nil {
		_ = handle.Close()
		return err
	}
	written, writeErr := handle.Write(data)
	syncErr := handle.Sync()
	closeErr := handle.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || written != len(data) {
		return errors.New("incomplete write of private file")
	}
	return privatefile.Check(path)
}

func readProxmoxCertificate(ctx context.Context, path string) (*x509.Certificate, error) {
	encoded, err := exec.CommandContext(ctx, "ssh", "-T", "-o", "BatchMode=yes", "pve",
		"sudo", "-n", "cat", path).Output()
	defer clear(encoded)
	if err != nil {
		return nil, fmt.Errorf("read Proxmox certificate %s: %w", path, err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", path)
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse Proxmox certificate %s: %w", path, err)
	}
	return parsed, nil
}

func startProxmoxAPIProxy(ctx context.Context, repositoryRoot, runtimeDir string) (string, string, func(), error) {
	readCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rootCA, err := readProxmoxCertificate(readCtx, "/etc/pve/pve-root-ca.pem")
	if err != nil {
		return "", "", nil, err
	}
	if !rootCA.IsCA || !rootCA.BasicConstraintsValid {
		return "", "", nil, errors.New("Proxmox root certificate is not a CA")
	}
	nodeCert, err := readProxmoxCertificate(readCtx, "/etc/pve/local/pve-ssl.pem")
	if err != nil {
		return "", "", nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCA)
	if _, err := nodeCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		DNSName:   "127.0.0.1",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return "", "", nil, fmt.Errorf("verify Proxmox node certificate against cluster root: %w", err)
	}
	caFile := filepath.Join(runtimeDir, "proxmox-api-ca.pem")
	if err := writePrivateBytes(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCA.Raw})); err != nil {
		return "", "", nil, fmt.Errorf("write Proxmox API CA bundle: %w", err)
	}
	port, err := reserveLoopbackPort()
	if err != nil {
		return "", "", nil, err
	}
	proxyPath := filepath.Join(repositoryRoot, "scripts", "dev", "ssh_loopback_proxy.py")
	cmd := exec.Command("python3", proxyPath, "--port", strconv.Itoa(port), "--target", "api")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return "", "", nil, fmt.Errorf("start Proxmox API loopback proxy: %w", err)
	}
	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	if err := verifyLoopbackProxyTLS(readCtx, port, roots); err != nil {
		cleanup()
		return "", "", nil, err
	}
	return fmt.Sprintf("https://127.0.0.1:%d", port), caFile, cleanup, nil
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

func verifyLoopbackProxyTLS(ctx context.Context, port int, roots *x509.CertPool) error {
	deadline := time.Now().Add(20 * time.Second)
	target := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		conn, dialErr := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", target)
		if dialErr == nil {
			tlsConn := tls.Client(conn, &tls.Config{
				RootCAs:    roots,
				ServerName: "127.0.0.1",
				MinVersion: tls.VersionTLS12,
			})
			_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
			handshakeErr := tlsConn.Handshake()
			_ = tlsConn.Close()
			if handshakeErr == nil {
				return nil
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("Proxmox loopback API proxy did not pass TLS verification")
}

func writeProxmoxTokenFile(ctx context.Context, wrapperPath, wrapperHome, runtimeDir string) (string, string, error) {
	tokDir, err := os.MkdirTemp(runtimeDir, "pve-tok-*")
	if err != nil {
		return "", "", fmt.Errorf("create private token directory: %w", err)
	}
	if err := os.Chmod(tokDir, 0o700); err != nil {
		_ = os.RemoveAll(tokDir)
		return "", "", err
	}
	tokenFile := filepath.Join(tokDir, "proxmox-api-token")
	cmd := exec.CommandContext(ctx, wrapperPath, "--write-proxmox-token", tokenFile)
	cmd.Env = []string{
		"HOME=" + wrapperHome,
		"RA8_TOFU_ENV=ra8ci-runner",
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	cmd.Stdout = io.Discard
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(tokDir)
		return "", "", fmt.Errorf("write ephemeral Proxmox token: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if err := privatefile.Check(tokenFile); err != nil {
		_ = os.RemoveAll(tokDir)
		return "", "", err
	}
	return tokDir, tokenFile, nil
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
	if err := validateReapSessionConfig(sessionCfg, os.Getenv); err != nil {
		return err
	}
	ctrlPath := strings.TrimSpace(os.Getenv(envControllerConfigFile))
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
	dsn := strings.TrimSpace(os.Getenv("RA8CI_DATABASE_URL"))
	if dsn == "" {
		return errors.New("ra8ci github listen requires RA8CI_DATABASE_URL")
	}
	stateKey, err := loadTerraformStateKey(os.Getenv(envTerraformStateKeyFile))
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
			runnerObserver, err := scaler.NewGitHubRunnerObserver(int64(sessionCfg.ScaleSetID), session)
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
