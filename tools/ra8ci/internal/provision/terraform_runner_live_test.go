//go:build darwin || linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/proxmox"
	"github.com/bsikar/ra8ci/internal/store"
)

type liveProxmoxClient interface {
	Get(context.Context, proxmox.Identity) (proxmox.VM, error)
	GetTemplate(context.Context, int) (proxmox.Template, error)
	BridgePresent(context.Context, string) (bool, error)
	OccupiedVMIDs(context.Context) ([]int, error)
	ClearInheritedProtection(context.Context, proxmox.Identity) error
}

type liveRunnerObserver struct {
	liveProxmoxClient
	repositoryRoot string
	runID          string
	vmid           int
	checkRecipeNet func(context.Context, string, string, int) (bool, error)
}

// BridgePresent checks Proxmox's configured node network inventory first, then
// falls back to lab-guest-policy.py check-network for the per-run runtime
// vmbr19 bridge that lab-guest.sh creates outside /etc/network/interfaces.
func (o *liveRunnerObserver) BridgePresent(ctx context.Context, name string) (bool, error) {
	present, err := o.liveProxmoxClient.BridgePresent(ctx, name)
	if err != nil || present || name != labCIBridge || o.runID == "" || o.vmid == 0 {
		return present, err
	}
	check := o.checkRecipeNet
	if check == nil {
		check = checkLiveRecipeBridge
	}
	return check(ctx, o.repositoryRoot, o.runID, o.vmid)
}

func checkLiveRecipeBridge(ctx context.Context, repositoryRoot, runID string, vmid int) (bool, error) {
	policyPath := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest-policy.py")
	cmd := exec.CommandContext(ctx, "python3", policyPath, "--profile", "linux",
		"--vm-id", strconv.Itoa(vmid), "check-network", runID)
	output, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	message := strings.TrimSpace(string(output))
	if strings.Contains(message, labCIBridge+" is not the active bridge owned by this recipe run") {
		return false, nil
	}
	return false, fmt.Errorf("verify temporary recipe bridge %s: %w: %s", labCIBridge, err, message)
}

func openLiveProvisioner(ctx context.Context, t *testing.T, repositoryRoot string, config liveRunnerConfig) (
	*proxmox.Client, *liveRunnerObserver, *liveRunnerLedger, *TerraformRunnerProvisioner, map[int]TerraformRunnerProfile) {
	t.Helper()
	runtime, err := OpenPinnedTerraformRuntime(ctx, config.Terraform)
	if err != nil {
		t.Fatalf("open pinned OpenTofu runtime through the OpenBao wrapper: %v", err)
	}
	allowedIDs := make([]int, 0, 19)
	for vmid := 9020; vmid <= 9039; vmid++ {
		if vmid != windowsLifecycleVMID {
			allowedIDs = append(allowedIDs, vmid)
		}
	}
	client, err := proxmox.New(proxmox.Config{Endpoint: config.Proxmox.Endpoint,
		CAFile: config.Proxmox.CAFile, TokenFile: config.Proxmox.TokenFile,
		Node: "pve1", Pool: "ra8-tf-lab", Storage: "ra8-tf-lab",
		AllowedVMIDs: allowedIDs, TemplateVMIDs: []int{9001}, Bridges: []string{labCIBridge},
		OperationTimeout: 10 * time.Minute})
	if err != nil {
		t.Fatalf("open constrained Proxmox client: %v", err)
	}
	if err := os.Remove(config.Proxmox.TokenFile); err != nil {
		t.Fatal("remove temporary Proxmox token file after client initialization")
	}
	observer := &liveRunnerObserver{liveProxmoxClient: client, repositoryRoot: repositoryRoot}
	ledger := &liveRunnerLedger{ops: make(map[string]store.RunnerVMOperation)}
	profiles := make(map[int]TerraformRunnerProfile, 19)
	for vmid := 9020; vmid <= 9039; vmid++ {
		if vmid == windowsLifecycleVMID {
			continue
		}
		profiles[vmid] = TerraformRunnerProfile{
			TemplateVMID: 9001, TemplateName: "ra8-lab-debian-template",
			Node: "pve1", Pool: "ra8-tf-lab", DatastoreID: "ra8-tf-lab", Bridge: labCIBridge,
			Cores: 4, MemoryMB: 8192, IPv4Address: fmt.Sprintf("%s%d/24", labCIAddressPrefix, vmid-8990),
			IPv4Gateway: labCIGateway, UserName: "ra8ci",
		}
	}
	keys, err := NewSSHAccessStore(filepath.Join(config.Terraform.StateDirectory, "live-ssh-keys"))
	if err != nil {
		t.Fatal("prepare private runner key store")
	}
	provisioner, err := NewTerraformRunnerProvisioner(&liveRunnerRuntime{inner: runtime, ledger: ledger},
		ledger, observer, keys, TerraformRunnerConfig{Actor: config.Runner.Actor,
			ProxmoxEndpoint: config.Proxmox.Endpoint, OpenBaoAddress: config.Runner.OpenBaoAddress,
			OpenBaoKVMount: config.Runner.OpenBaoKVMount, OpenBaoSecretPath: config.Runner.OpenBaoSecretPath,
			Profiles: profiles, ModuleDirectory: config.Runner.ModuleDirectory})
	if err != nil {
		t.Fatalf("construct constrained Terraform runner provisioner: %v", err)
	}
	return client, observer, ledger, provisioner, profiles
}

func exerciseLiveLifecycle(ctx context.Context, t *testing.T, repositoryRoot string, config liveRunnerConfig,
	client *proxmox.Client, ledger *liveRunnerLedger, provisioner *TerraformRunnerProvisioner,
	vm store.RunnerVM, identity proxmox.Identity, profile TerraformRunnerProfile) {
	t.Helper()
	diagDir := config.Terraform.DiagnosticDirectory
	clone := ledger.beginClone()
	cloneResult, err := provisioner.Clone(ctx, clone, proxmox.CloneSpec{Target: identity,
		TemplateVMID: 9001, TemplateName: vm.TemplateName, TemplateDigest: vm.TemplateDigest})
	if err != nil {
		t.Fatalf("clone runner guest: %v%s", err, liveTerraformDiagnostics(diagDir))
	}
	if settleErr := ledger.settle(clone, cloneResult); settleErr != nil {
		t.Fatalf("reconcile runner guest after clone: %v", settleErr)
	}
	cloned, err := client.Get(ctx, identity)
	if err != nil || cloned.Protected {
		t.Fatalf("verify clone is unprotected: protected=%t err=%v", cloned.Protected, err)
	}
	t.Logf("clone unprotected: VMID %d has protection disabled", identity.VMID)
	start := ledger.begin("start")
	startResult, err := provisioner.Start(ctx, start, identity)
	if err != nil {
		t.Fatalf("start runner guest: %v%s", err, liveTerraformDiagnostics(diagDir))
	}
	if settleErr := ledger.settle(start, startResult); settleErr != nil {
		t.Fatalf("reconcile runner guest after start: %v", settleErr)
	}
	probeRunnerSSH(ctx, t, repositoryRoot, identity.VMID, profile.IPv4Address)
	stop := ledger.begin("stop")
	stopResult, err := provisioner.Stop(ctx, stop, identity, liveIdleProof(identity))
	if err != nil {
		t.Fatalf("stop runner guest: %v%s", err, liveTerraformDiagnostics(diagDir))
	}
	if settleErr := ledger.settle(stop, stopResult); settleErr != nil {
		t.Fatalf("reconcile runner guest after stop: %v", settleErr)
	}
	observed, err := client.Get(ctx, identity)
	if err != nil {
		t.Fatalf("observe stopped runner guest before destroy: %v", err)
	}
	destroy := ledger.begin("destroy")
	destroyResult, err := provisioner.Destroy(ctx, destroy, identity, proxmox.DestroyProof{
		IdleProof: liveIdleProof(identity), ApprovalID: "0192f3a4-b5c6-7d8e-9f01-1234567890b2",
		ExpectedConfigDigest: observed.ConfigDigest, RunnerDeregistered: true, StateReconciled: true,
	})
	if err != nil {
		t.Fatalf("destroy runner guest: %v%s", err, liveTerraformDiagnostics(diagDir))
	}
	if settleErr := ledger.settle(destroy, destroyResult); settleErr != nil {
		t.Fatalf("reconcile runner guest after destroy: %v", settleErr)
	}
}

func verifyLiveWrapperConfig(t *testing.T, repositoryRoot string, config liveRunnerConfig) {
	t.Helper()
	wrapperPath := filepath.Join(repositoryRoot, "infra", "terraform", "run-with-openbao.sh")
	if config.Terraform.CommandWrapper != wrapperPath {
		t.Fatal("live lifecycle requires the repository OpenBao wrapper")
	}
	wrapperRoot := filepath.Dir(wrapperPath)
	if config.Terraform.EnvironmentDirectory != filepath.Join(wrapperRoot, "environments", "ra8ci-runner") ||
		config.Runner.ModuleDirectory != filepath.Join(wrapperRoot, "modules", "ra8ci_ephemeral_runner") {
		t.Fatal("live lifecycle must use the current ra8ci-runner environment and module")
	}
	operatorHome, err := os.UserHomeDir()
	if err != nil || config.Terraform.WrapperHome != operatorHome {
		t.Fatal("live lifecycle wrapper must use the current controller user's protected credential context")
	}
}

func assertGuestAbsentAfterDestroy(ctx context.Context, t *testing.T, client *proxmox.Client, identity proxmox.Identity) {
	t.Helper()
	if _, err := client.Get(ctx, identity); !errors.Is(err, proxmox.ErrNotFound) {
		t.Fatalf("independent Proxmox read after destroy did not report not-found: %v", err)
	}
	occupied, err := client.OccupiedVMIDs(ctx)
	if err != nil {
		t.Fatalf("independently list Proxmox VMIDs after destroy: %v", err)
	}
	for _, vmid := range occupied {
		if vmid == identity.VMID {
			t.Fatal("independent Proxmox inventory still contains the runner VMID")
		}
	}
	t.Logf("guest destroyed: VMID %d is absent from Proxmox inventory", identity.VMID)
}

func setupLiveReservation(ctx context.Context, t *testing.T, repositoryRoot, jobID string, workflowRunID int64) (
	liveRunnerConfig, *proxmox.Client, *liveRunnerLedger, *TerraformRunnerProvisioner,
	store.RunnerVM, proxmox.Identity, TerraformRunnerProfile) {
	t.Helper()
	config := createLiveRunnerConfig(t, repositoryRoot)
	verifyLiveWrapperConfig(t, repositoryRoot, config)
	client, observer, ledger, provisioner, profiles := openLiveProvisioner(ctx, t, repositoryRoot, config)
	input := store.RunnerVMInput{ScaleSetID: 1, JobID: jobID,
		RunnerRequestID: 1, WorkflowRunID: workflowRunID, WorkflowAttempt: 1,
		Repository: "owner/repo", WorkflowRef: "refs/heads/dev",
		CommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	vm, created, err := provisioner.Reserve(ctx, input, time.Now().Add(time.Hour))
	if err != nil || !created {
		t.Fatalf("reserve live runner VMID: created=%t err=%v", created, err)
	}
	runID := fmt.Sprintf("%016x", uint64(vm.WorkflowRunID))
	output, err := runLiveLabNetworkAction(ctx, repositoryRoot, "up", runID, vm.VMID)
	if err != nil {
		t.Fatalf("bring up the live test's reviewed lab network: %v: %s", err, output)
	}
	observer.runID = runID
	observer.vmid = vm.VMID
	t.Log(output)
	t.Cleanup(func() {
		observer.runID = ""
		observer.vmid = 0
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cleanupCancel()
		downOut, downErr := runLiveLabNetworkAction(cleanupCtx, repositoryRoot, "down", runID, vm.VMID)
		if downErr != nil {
			t.Errorf("live lifecycle network cleanup failed: %v: %s", downErr, downOut)
			return
		}
		t.Log(downOut)
	})
	identity := proxmox.Identity{VMID: vm.VMID, Node: vm.Node, Pool: vm.Pool, Storage: vm.Storage,
		Name: vm.Name, ReservationID: vm.ID, CreationOperationID: vm.CreationOperationID,
		RunID: runID}
	t.Cleanup(func() {
		if err := cleanupLiveRunner(provisioner, client, ledger, identity); err != nil {
			t.Errorf("live lifecycle cleanup needs operator attention: %v", err)
		}
	})
	return config, client, ledger, provisioner, vm, identity, profiles[vm.VMID]
}

func TestLiveTerraformRunnerLifecycle(t *testing.T) {
	if os.Getenv("RA8CI_LAB_LIFECYCLE") != "1" {
		t.Skip("set RA8CI_LAB_LIFECYCLE=1 on the controller to run live lifecycle acceptance")
	}
	_, sourceFile, _, sourceOK := goruntime.Caller(0)
	if !sourceOK {
		t.Fatal("locate live lifecycle test source")
	}
	repositoryRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../../../.."))
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Minute)
	defer cancel()
	baseWorkflowRunID := time.Now().Unix()

	t.Run("failed_after_clone_cleanup", func(t *testing.T) {
		config, client, ledger, provisioner, vm, identity, _ := setupLiveReservation(
			ctx, t, repositoryRoot, "live-failed-clone-cleanup", baseWorkflowRunID)
		diagDir := config.Terraform.DiagnosticDirectory
		clone := ledger.beginClone()
		cloneResult, err := provisioner.Clone(ctx, clone, proxmox.CloneSpec{Target: identity,
			TemplateVMID: 9001, TemplateName: vm.TemplateName, TemplateDigest: vm.TemplateDigest})
		if err != nil {
			t.Fatalf("clone runner guest for post-clone cleanup proof: %v%s", err, liveTerraformDiagnostics(diagDir))
		}
		if settleErr := ledger.settle(clone, cloneResult); settleErr != nil {
			t.Fatalf("reconcile runner guest after clone: %v", settleErr)
		}
		cloned, err := client.Get(ctx, identity)
		if err != nil || cloned.Protected || cloned.Status != "stopped" {
			t.Fatalf("verify cloned stopped unprotected guest: status=%q protected=%t err=%v",
				cloned.Status, cloned.Protected, err)
		}
		t.Logf("clone unprotected: VMID %d has protection disabled before simulated post-clone abort", identity.VMID)
		if err := cleanupLiveRunner(provisioner, client, ledger, identity); err != nil {
			t.Fatalf("cleanupLiveRunner after post-clone abort failed: %v%s", err, liveTerraformDiagnostics(diagDir))
		}
		assertGuestAbsentAfterDestroy(ctx, t, client, identity)
		t.Logf("post-clone failure cleanup passed: VMID %d destroyed, reconciled, and absent", identity.VMID)
	})

	t.Run("full_lifecycle", func(t *testing.T) {
		config, client, ledger, provisioner, vm, identity, profile := setupLiveReservation(
			ctx, t, repositoryRoot, "live-lifecycle-acceptance", baseWorkflowRunID+1)
		exerciseLiveLifecycle(ctx, t, repositoryRoot, config, client, ledger, provisioner, vm, identity, profile)
		assertGuestAbsentAfterDestroy(ctx, t, client, identity)
		t.Logf("live lifecycle passed: VMID %d cloned, started, boot-probed, stopped, destroyed, reconciled, and absent", identity.VMID)
	})
}

func runLiveLabNetworkAction(ctx context.Context, repositoryRoot, action, runID string, vmid int) (string, error) {
	script := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest.sh")
	cmd := exec.CommandContext(ctx, script, "network", action, runID)
	env := make([]string, 0, len(os.Environ())+2)
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if key == "RA8_TOFU_GUEST_PROFILE" || key == "RA8_TOFU_GUEST_VM_ID" {
			continue
		}
		env = append(env, item)
	}
	env = append(env, "RA8_TOFU_GUEST_PROFILE=linux", "RA8_TOFU_GUEST_VM_ID="+strconv.Itoa(vmid))
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func startLiveGuestSSHProxy(t *testing.T, repositoryRoot string, vmid int) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("reserve a local guest SSH proxy port")
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	proxyPath := filepath.Join(repositoryRoot, "scripts", "dev", "ssh_loopback_proxy.py")
	command := exec.Command("python3", proxyPath, "--port", strconv.Itoa(port),
		"--target", "guest", "--vmid", strconv.Itoa(vmid))
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		t.Fatal("start the fixed guest SSH loopback proxy")
	}
	t.Cleanup(func() {
		if command.Process != nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func probeRunnerSSH(ctx context.Context, t *testing.T, repositoryRoot string, vmid int, prefix string) {
	t.Helper()
	network, err := netip.ParsePrefix(prefix)
	expected := fmt.Sprintf("%s%d", labCIAddressPrefix, vmid-8990)
	if err != nil || network.Addr().String() != expected {
		t.Fatal("invalid reviewed runner SSH address")
	}
	proxyAddress := startLiveGuestSSHProxy(t, repositoryRoot, vmid)
	deadline := time.Now().Add(4 * time.Minute)
	var buffer [64]byte
	for time.Now().Before(deadline) {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		connection, dialErr := (&net.Dialer{}).DialContext(probeCtx, "tcp", proxyAddress)
		cancel()
		if dialErr == nil {
			_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
			readCount, _ := connection.Read(buffer[:])
			_ = connection.Close()
			if strings.HasPrefix(string(buffer[:readCount]), "SSH-2.0-") {
				t.Logf("guest SSH ready: VMID %d answered SSH-2.0 banner at %s", vmid, expected)
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatal("runner did not pass the bounded SSH boot probe")
}

type liveRunnerCleanupClient interface {
	Get(context.Context, proxmox.Identity) (proxmox.VM, error)
	ClearInheritedProtection(context.Context, proxmox.Identity) error
}

func reconcilePendingLiveOp(ctx context.Context, provisioner *TerraformRunnerProvisioner,
	ledger *liveRunnerLedger, identity proxmox.Identity) (string, error) {
	op, getErr := ledger.GetRunnerVMOperation(ctx, ledger.vm.CurrentOperationID)
	if getErr != nil {
		return "", errors.New("cannot read unresolved lifecycle operation")
	}
	result, reconcileErr := provisioner.Reconcile(ctx, op.ID, identity, op.Kind, "")
	if reconcileErr != nil {
		return "", fmt.Errorf("cannot reconcile unresolved %s operation: %w", op.Kind, reconcileErr)
	}
	if result.TerraformEvidence != nil {
		if ledger.settle(proxmox.Action{ID: op.ID}, result) != nil {
			return "", errors.New("cannot settle reconciled lifecycle operation")
		}
		return op.Kind, nil
	}
	if result.TerraformPreflightNoEffect != nil {
		if ledger.settleNoEffect(proxmox.Action{ID: op.ID}) != nil {
			return "", errors.New("cannot settle lifecycle operation with no effect")
		}
		return op.Kind, nil
	}
	return "", errors.New("lifecycle operation has no safe reconciliation evidence")
}

func reconcileAndObserveLiveCleanup(ctx context.Context, provisioner *TerraformRunnerProvisioner,
	client liveRunnerCleanupClient, ledger *liveRunnerLedger, identity proxmox.Identity) (proxmox.VM, bool, error) {
	kind, err := reconcilePendingLiveOp(ctx, provisioner, ledger, identity)
	if err != nil {
		return proxmox.VM{}, false, err
	}
	observed, err := client.Get(ctx, identity)
	if errors.Is(err, proxmox.ErrNotFound) {
		return proxmox.VM{}, true, nil
	}
	if err != nil {
		return proxmox.VM{}, false, fmt.Errorf("read runner guest after reconciliation: %w", err)
	}
	if observed.Locked {
		return proxmox.VM{}, false, fmt.Errorf("runner guest lock %q is held after reconciliation; cleanup refused", observed.Lock)
	}
	if kind == "clone" && observed.Protected && observed.Status == "stopped" {
		if err := client.ClearInheritedProtection(ctx, identity); err != nil {
			return proxmox.VM{}, false, fmt.Errorf("clear inherited clone protection during cleanup: %w", err)
		}
		observed, err = client.Get(ctx, identity)
		if err != nil {
			return proxmox.VM{}, false, fmt.Errorf("re-read runner guest after clearing inherited protection: %w", err)
		}
	}
	return observed, false, nil
}

func cleanupLiveRunner(provisioner *TerraformRunnerProvisioner, client liveRunnerCleanupClient,
	ledger *liveRunnerLedger, identity proxmox.Identity) error {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	observed, err := client.Get(ctx, identity)
	if errors.Is(err, proxmox.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read runner guest before cleanup: %w", err)
	}
	if observed.Locked {
		return fmt.Errorf("runner guest lock %q is held; cleanup refused", observed.Lock)
	}
	if ledger.vm.UnknownOutcome && ledger.vm.CurrentOperationID != "" {
		var absent bool
		observed, absent, err = reconcileAndObserveLiveCleanup(ctx, provisioner, client, ledger, identity)
		if err != nil || absent {
			return err
		}
	}
	if observed.Protected {
		return errors.New("runner guest protection flag is enabled; cleanup refused")
	}
	if observed.Status == "running" {
		stop := ledger.begin("stop")
		result, stopErr := provisioner.Stop(ctx, stop, identity, liveIdleProof(identity))
		if stopErr != nil || ledger.settle(stop, result) != nil {
			return errors.New("could not safely stop runner guest during cleanup")
		}
		observed, err = client.Get(ctx, identity)
		if err != nil {
			return errors.New("could not verify stopped runner guest during cleanup")
		}
	}
	if observed.Status != "stopped" {
		return fmt.Errorf("runner guest is %s, not stopped; cleanup refused", observed.Status)
	}
	destroy := ledger.begin("destroy")
	result, destroyErr := provisioner.Destroy(ctx, destroy, identity, proxmox.DestroyProof{
		IdleProof: liveIdleProof(identity), ApprovalID: "0192f3a4-b5c6-7d8e-9f01-1234567890b3",
		ExpectedConfigDigest: observed.ConfigDigest, RunnerDeregistered: true, StateReconciled: true,
	})
	if destroyErr != nil || ledger.settle(destroy, result) != nil {
		return errors.New("could not destroy runner guest during cleanup")
	}
	if _, err := client.Get(ctx, identity); !errors.Is(err, proxmox.ErrNotFound) {
		return errors.New("independent Proxmox read still finds runner guest after cleanup")
	}
	return nil
}

func liveIdleProof(identity proxmox.Identity) proxmox.IdleProof {
	return proxmox.IdleProof{VMID: identity.VMID, ReservationID: identity.ReservationID,
		EvidenceID: "0192f3a4-b5c6-7d8e-9f01-1234567890b4", ObservedAt: time.Now(),
		Drained: true, NoActiveJob: true}
}

var liveDiagnosticSecret = regexp.MustCompile(`(PVEAPIToken=\S+|hvs\.[A-Za-z0-9_-]+|s\.[A-Za-z0-9]{24,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}=[0-9a-f-]+)`)

// liveTerraformDiagnostics returns the Error blocks from OpenTofu stderr
// files the runtime saved, at most 40 lines, with token-shaped values
// redacted, so an operator sees why a lifecycle command failed.
func liveTerraformDiagnostics(directory string) string {
	paths, _ := filepath.Glob(filepath.Join(directory, "*.stderr"))
	if len(paths) == 0 {
		return ""
	}
	var lines []string
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		inError := false
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "Error:") {
				inError = true
			}
			if inError && len(lines) < 40 {
				lines = append(lines, liveDiagnosticSecret.ReplaceAllString(line, "[redacted]"))
			}
		}
		clear(data)
	}
	if len(lines) == 0 {
		return "\nOpenTofu stderr held no Error block"
	}
	return "\nOpenTofu stderr:\n" + strings.Join(lines, "\n")
}
