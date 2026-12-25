// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type w29FakeLedger struct {
	mu         sync.Mutex
	vm         store.RunnerVM
	vmErr      error
	op         store.RunnerVMOperation
	opErr      error
	state      []byte
	hasState   bool
	stateErr   error
	locked     bool
	lockedErr  error
	beginOK    bool
	beginErr   error
	planErr    error
	planCalls  int
	beginCalls int
	onApply    func()
}

func (l *w29FakeLedger) GetRunnerVM(_ context.Context, _ string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.vm, l.vmErr
}

func (l *w29FakeLedger) ReserveRunnerVM(_ context.Context, _ string, _ store.RunnerVMInput, _ time.Duration) (store.RunnerVM, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.vm, false, l.vmErr
}

func (l *w29FakeLedger) GetRunnerVMOperation(_ context.Context, _ string) (store.RunnerVMOperation, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.op, l.opErr
}

func (l *w29FakeLedger) RecordRunnerVMTerraformPlan(_ context.Context, _, _ string, _ int64, _ string, ev store.RunnerVMTerraformPlanEvidence) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.planCalls++
	if l.planErr != nil {
		return l.planErr
	}
	l.op.ProviderKind = store.ProviderKindTerraform
	l.op.PlanSHA256 = ev.PlanSHA256
	l.op.StateIdentitySHA256 = ev.StateIdentitySHA256
	return nil
}

func (l *w29FakeLedger) BeginRunnerVMTerraformApply(_ context.Context, _, _ string, _ int64, _, _ string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.beginCalls++
	if l.beginErr != nil {
		return false, l.beginErr
	}
	now := time.Now().UTC()
	l.op.TerraformApplyStartedAt = &now
	if l.onApply != nil {
		l.onApply()
	}
	return l.beginOK, nil
}

func (l *w29FakeLedger) ReadRunnerVMTerraformState(_ context.Context, _ string) ([]byte, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.state...), l.hasState, l.stateErr
}

func (l *w29FakeLedger) RunnerVMTerraformStateLocked(_ context.Context, _ string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.locked, l.lockedErr
}

type w29FakeObserver struct {
	mu           sync.Mutex
	vm           scaleset.VM
	getErr       error
	tmpl         scaleset.Template
	tmplErr      error
	netPresent   bool
	netErr       error
	clearProtErr error
	clearedProt  int
}

func (o *w29FakeObserver) Get(_ context.Context, _ scaleset.Identity) (scaleset.VM, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.vm, o.getErr
}

func (o *w29FakeObserver) GetTemplate(_ context.Context, _ string) (scaleset.Template, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.tmpl, o.tmplErr
}

func (o *w29FakeObserver) NetworkPresent(_ context.Context, _ string) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.netPresent, o.netErr
}

func (o *w29FakeObserver) ClearInheritedProtection(_ context.Context, _ scaleset.Identity) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.clearedProt++
	if o.clearProtErr == nil {
		o.vm.Protected = false
	}
	return o.clearProtErr
}

func w29SetupFakeTofuRuntime(t *testing.T, stateJSON string) (*TerraformRuntime, string, string) {
	t.Helper()
	base := t.TempDir()
	binDir := filepath.Join(base, "bin")
	envDir := filepath.Join(base, "ra8ci-runner")
	stateDir := filepath.Join(base, "state")
	cacheDir := filepath.Join(base, "cache")
	diagDir := filepath.Join(base, "diag")
	homeDir := filepath.Join(base, "home")
	for _, d := range []string{binDir, envDir, stateDir, cacheDir, diagDir, homeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	_ = os.WriteFile(filepath.Join(envDir, "main.tf"), []byte("# fake module\n"), 0o600)
	_ = os.WriteFile(filepath.Join(envDir, ".terraform.lock.hcl"), []byte("# lock\n"), 0o600)

	stateOutFile := filepath.Join(base, "state_pull.json")
	_ = os.WriteFile(stateOutFile, []byte(stateJSON), 0o600)

	tofuPath := filepath.Join(binDir, "tofu")
	tofuScript := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"  version) echo '{\"terraform_version\":\"1.9.0\"}'; exit 0 ;;\n" +
		"  init) mkdir -p \"$TF_DATA_DIR\"; touch \"$TF_DATA_DIR/terraform.tfstate\"; exit 0 ;;\n" +
		"  plan)\n" +
		"    for a in \"$@\"; do\n" +
		"      case \"$a\" in -out=*) printf 'saved-plan' > \"${a#-out=}\" ;; esac\n" +
		"    done\n" +
		"    exit 0 ;;\n" +
		"  apply) exit 0 ;;\n" +
		"  state) cat '" + stateOutFile + "'; exit 0 ;;\n" +
		"esac\n" +
		"exit 1\n"
	if err := os.WriteFile(tofuPath, []byte(tofuScript), 0o700); err != nil {
		t.Fatalf("write fake tofu: %v", err)
	}
	tofuDigest, err := fileSHA256(tofuPath, maxTerraformBinaryBytes)
	if err != nil {
		t.Fatalf("fileSHA256 tofu: %v", err)
	}
	wrapperPath := filepath.Join(binDir, "tofu-wrapper")
	wrapperScript := "#!/bin/sh\nexec '" + tofuPath + "' \"$@\"\n"
	if err := os.WriteFile(wrapperPath, []byte(wrapperScript), 0o700); err != nil {
		t.Fatalf("write wrapper: %v", err)
	}

	keyDir := filepath.Join(base, "keys")
	_ = os.MkdirAll(keyDir, 0o700)
	certFile := filepath.Join(keyDir, "cli.pem")
	keyFile := filepath.Join(keyDir, "cli.key")
	caFile := filepath.Join(keyDir, "ca.pem")
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ra8-w29-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ra8-w29-cli"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("cli cert: %v", err)
	}
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600)

	cfg := TerraformConfig{
		BinaryPath:           tofuPath,
		BinarySHA256:         tofuDigest,
		Version:              "1.9.0",
		EnvironmentDirectory: envDir,
		StateDirectory:       stateDir,
		PluginCacheDirectory: cacheDir,
		DiagnosticDirectory:  diagDir,
		OperationTimeout:     30 * time.Second,
		CommandWrapper:       wrapperPath,
		WrapperHome:          homeDir,
		Backend: HTTPBackendConfig{
			ServerURL:             "https://ci.example.test:8443",
			ClientCertificateFile: certFile,
			ClientPrivateKeyFile:  keyFile,
			ServerCABundleFile:    caFile,
		},
	}
	rt, err := openTerraformRuntime(context.Background(), cfg)
	if err != nil {
		t.Fatalf("openTerraformRuntime: %v", err)
	}
	return rt, envDir, stateOutFile
}

func TestProvisionTerraformRuntimeSessionAndProvisionerLifecycleW29(t *testing.T) {
	// Cross-OS unit checks: nil runnerConfig, validateTerraformOrigin, validTerraformIdleProof,
	// transientPostApplyLag, isEncryptedOpenTofuState, saveTerraformDiagnostics.
	if got := (*TerraformRuntime)(nil).runnerConfig(); got.BinaryPath != "" {
		t.Fatalf("nil runnerConfig = %+v", got)
	}
	for _, bad := range []string{"", "http://ci.example.test", "https://user:pass@ci.example.test", "https://ci.example.test/path", "https://ci.example.test?q=1", "https://ci.example.test#frag"} {
		if _, err := validateTerraformOrigin(bad); err == nil {
			t.Fatalf("validateTerraformOrigin(%q) expected error", bad)
		}
	}
	if _, err := validateTerraformOrigin("https://ci.example.test:8443"); err != nil {
		t.Fatalf("validateTerraformOrigin valid = %v", err)
	}
	evID, _ := store.NewID()
	idleID := scaleset.Identity{InstanceID: "slot-1", ReservationID: "r1"}
	if !validTerraformIdleProof(idleID, scaleset.IdleProof{EvidenceID: evID, InstanceID: "slot-1", ReservationID: "r1", Drained: true, NoActiveJob: true, ObservedAt: time.Now().UTC()}) ||
		validTerraformIdleProof(idleID, scaleset.IdleProof{Drained: true, NoActiveJob: false}) {
		t.Fatal("validTerraformIdleProof mismatch")
	}
	if !transientPostApplyLag(scaleset.ErrSettling) ||
		!transientPostApplyLag(scaleset.ErrUnavailable) ||
		transientPostApplyLag(errors.New("permanent")) {
		t.Fatal("transientPostApplyLag mismatch")
	}
	if !isEncryptedOpenTofuState([]byte(`{"encrypted_data":"abc"}`)) ||
		isEncryptedOpenTofuState([]byte(`{"version":4}`)) ||
		isEncryptedOpenTofuState([]byte(`not-json`)) {
		t.Fatal("isEncryptedOpenTofuState mismatch")
	}
	if s := saveTerraformDiagnostics("", "plan", []byte("err")); s != "" {
		t.Fatalf("disabled diagnostics = %q", s)
	}
	diagDir := t.TempDir()
	if s := saveTerraformDiagnostics(diagDir, "plan", []byte("sample stderr")); !strings.Contains(s, "stderr saved to") {
		t.Fatalf("enabled diagnostics = %q", s)
	}
	if s := saveTerraformDiagnostics(filepath.Join(diagDir, "missing"), "plan", []byte("x")); !strings.Contains(s, "could not be saved") {
		t.Fatalf("missing dir diagnostics = %q", s)
	}

	// openTerraformRuntime error branches.
	if _, err := openTerraformRuntime(nil, TerraformConfig{}); err == nil {
		t.Fatal("nil ctx openTerraformRuntime must fail")
	}
	if _, err := openTerraformRuntime(context.Background(), TerraformConfig{BinaryPath: "relative/tofu"}); err == nil {
		t.Fatal("relative BinaryPath must fail")
	}

	if runtime.GOOS == "windows" {
		return
	}

	resID, _ := store.NewID()
	opID, _ := store.NewID()
	runID := "0123456789abcdef"
	stateJSON := `{"version":4,"terraform_version":"1.9.0","serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","resources":[{"mode":"managed","type":"mock_vm","name":"runner","instances":[{"attributes":{"id":"vm-100","reservation_id":"` + resID + `"}}]}]}`
	rt, envDir, _ := w29SetupFakeTofuRuntime(t, stateJSON)
	if rt.runnerConfig().Version != "1.9.0" {
		t.Fatalf("runnerConfig version = %q", rt.runnerConfig().Version)
	}

	// WithSession invalid args + full Init/Plan/Apply/StatePull flow.
	if err := (*TerraformRuntime)(nil).WithSession(context.Background(), resID, func(*TerraformSession) error { return nil }); err == nil {
		t.Fatal("nil runtime WithSession must fail")
	}
	if err := rt.WithSession(context.Background(), "bad-id", func(*TerraformSession) error { return nil }); err == nil {
		t.Fatal("bad reservationID WithSession must fail")
	}
	err := rt.WithSession(context.Background(), resID, func(s *TerraformSession) error {
		if err := s.Init(context.Background()); err != nil {
			return err
		}
		// Second Init hits already-initialized fast path.
		if err := s.Init(context.Background()); err != nil {
			return err
		}
		varFile := filepath.Join(s.workspace, "vars.tfvars.json")
		if err := os.WriteFile(varFile, []byte(`{"name":"r1"}`), 0o600); err != nil {
			return err
		}
		planFile, planDigest, err := s.Plan(context.Background(), opID, varFile, false)
		if err != nil || planFile == "" || planDigest == "" {
			t.Fatalf("Plan(create) = (%q, %q, %v)", planFile, planDigest, err)
		}
		if err := s.Apply(context.Background(), planFile, planDigest); err != nil {
			t.Fatalf("Apply = %v", err)
		}
		pulled, err := s.StatePull(context.Background())
		if err != nil || !strings.Contains(string(pulled), "mock_vm") {
			t.Fatalf("StatePull = (%q, %v)", string(pulled), err)
		}
		// Plan(destroy=true) branch.
		opID2, _ := store.NewID()
		if _, _, err := s.Plan(context.Background(), opID2, varFile, true); err != nil {
			t.Fatalf("Plan(destroy) = %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithSession full flow: %v", err)
	}

	// Build TerraformRunnerProvisioner and drive Get, Clone, Start, Stop, Destroy, Reconcile!
	resID, _ = store.NewID()
	opID, _ = store.NewID()
	keyDir := filepath.Join(t.TempDir(), "sshkeys")
	keys, err := NewSSHAccessStore(keyDir)
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}
	tmplDigest := strings.Repeat("a", 64)
	runID = store.ReservationRunID(resID)
	vmRec := store.RunnerVM{
		ID: resID,
		RunnerVMInput: store.RunnerVMInput{
			Provider:       "proxmox",
			InstanceID:     "slot-1",
			Location:       "pve1",
			Scope:          "local",
			Storage:        "local-lvm",
			TemplateID:     "tmpl-1",
			TemplateName:   "ra8-linux",
			TemplateDigest: tmplDigest,
			Name:           "ra8-runner-slot-1",
		},
		CreationOperationID: opID,
		CurrentOperationID:  opID,
		UnknownOutcome:      true,
		ExternalRunnerName:  "ra8-runner-slot-1",
	}
	ledger := &w29FakeLedger{
		vm:       vmRec,
		state:    []byte(stateJSON),
		hasState: true,
		beginOK:  true,
		op: store.RunnerVMOperation{
			ID:           opID,
			RunnerVMID:   resID,
			Kind:         "clone",
			Status:       "unresolved",
			ProviderKind: store.ProviderKindDirect,
		},
	}
	obs := &w29FakeObserver{
		vm: scaleset.VM{
			Identity: scaleset.Identity{
				InstanceID: "slot-1", Location: "pve1", Scope: "local", Storage: "local-lvm",
				Name: "ra8-runner-slot-1", ReservationID: resID, RunID: runID,
			},
			Status:    "running",
			Protected: true,
		},
		tmpl:       scaleset.Template{ID: "tmpl-1", Name: "ra8-linux", Template: true, Status: "stopped", Location: "pve1", Scope: "local", ConfigDigest: tmplDigest},
		netPresent: true,
	}
	prof := TerraformRunnerProfile{
		InstanceID:   "slot-1",
		GuestOS:      "linux",
		Name:         "ra8-runner-slot-1",
		RunnerName:   "ra8-runner-slot-1",
		TemplateID:   "tmpl-1",
		TemplateName: "ra8-linux",
		Location:     "pve1",
		Scope:        "local",
		Storage:      "local-lvm",
		Network:      "vmbr0",
		Cores:        4,
		MemoryMB:     4096,
		IPv4Address:  "",
		IPv4Gateway:  "",
		UserName:     "runner",
	}
	provCfg := TerraformRunnerConfig{
		Actor:                "controller-w29",
		ProviderEndpoint:     "https://pve.example.test:8006",
		VMResourceType:       "mock_vm",
		VMResourceName:       "runner",
		EndpointVariableName: "provider_endpoint",
		OpenBaoAddress:       "https://bao.example.test:8200",
		OpenBaoKVMount:       "secret",
		OpenBaoSecretPath:    "ra8ci/runner",
		Profiles:             map[string]TerraformRunnerProfile{"slot-1": prof},
		ModuleDirectory:      envDir,
		InstanceAllowed:      func(id string) bool { return id == "slot-1" },
		BuildVariables: func(in labsupply.TerraformVariablesInput) (map[string]any, error) {
			return map[string]any{"instance_id": in.InstanceID, "reservation_id": in.ReservationID}, nil
		},
		VerifyStateResource: func(_ map[string]json.RawMessage, _ labsupply.TerraformStateVerifyInput) error {
			return nil
		},
	}

	// Constructor validation error + valid construction.
	if _, err := NewTerraformRunnerProvisioner(nil, ledger, obs, keys, provCfg); err == nil {
		t.Fatal("nil runtime NewTerraformRunnerProvisioner must fail")
	}
	prov, err := NewTerraformRunnerProvisioner(rt, ledger, obs, keys, provCfg)
	if err != nil {
		t.Fatalf("NewTerraformRunnerProvisioner valid: %v", err)
	}

	ctx := context.Background()
	ident := scaleset.Identity{
		InstanceID: "slot-1", Location: "pve1", Scope: "local", Storage: "local-lvm",
		Name: "ra8-runner-slot-1", ReservationID: resID, CreationOperationID: opID, RunID: runID,
	}

	// Get delegates to observer.
	if gotVM, err := prov.Get(ctx, ident); err != nil || gotVM.Status != "running" {
		t.Fatalf("prov.Get = (%+v, %v)", gotVM, err)
	}

	// Clone -> Start -> Stop -> Destroy!
	// Before Clone apply, the VM must be absent; once Terraform applies, the observer reports it stopped & protected.
	obs.getErr = scaleset.ErrNotFound
	ledger.onApply = func() {
		obs.mu.Lock()
		obs.getErr = nil
		obs.vm.Status = "stopped"
		obs.vm.Protected = true
		obs.vm.Locked = false
		obs.vm.ConfigDigest = strings.Repeat("b", 40)
		obs.mu.Unlock()
	}
	cloneSpec := scaleset.CloneSpec{
		TemplateID:     "tmpl-1",
		TemplateName:   "ra8-linux",
		TemplateDigest: tmplDigest,
		Target:         ident,
	}
	res, err := prov.Clone(ctx, scaleset.Action{ID: opID}, cloneSpec)
	ledger.onApply = nil
	if err != nil || res.TerraformEvidence == nil || res.TerraformEvidence.Outcome != "succeeded" {
		t.Fatalf("prov.Clone = (%+v, %v)", res, err)
	}
	if obs.clearedProt == 0 {
		t.Fatal("expected ClearInheritedProtection to be called on protected clone")
	}

	// Start transitions stopped -> running via apply+reconcile.
	opStart, _ := store.NewID()
	ledger.vm.CurrentOperationID = opStart
	ledger.vm.UnknownOutcome = true
	ledger.op = store.RunnerVMOperation{
		ID: opStart, RunnerVMID: resID, Kind: "start", Status: "unresolved",
		ProviderKind: store.ProviderKindDirect,
	}
	ledger.onApply = func() {
		obs.mu.Lock()
		obs.vm.Status = "running"
		obs.mu.Unlock()
	}
	if _, err := prov.Start(ctx, scaleset.Action{ID: opStart}, ident); err != nil {
		t.Fatalf("prov.Start = %v", err)
	}
	ledger.onApply = nil

	// Stop requires valid IdleProof; transitions running -> stopped via apply+reconcile.
	opStop, _ := store.NewID()
	if _, err := prov.Stop(ctx, scaleset.Action{ID: opStop}, ident, scaleset.IdleProof{}); err == nil {
		t.Fatal("prov.Stop without IdleProof must fail")
	}
	ledger.vm.CurrentOperationID = opStop
	ledger.vm.UnknownOutcome = true
	ledger.op = store.RunnerVMOperation{
		ID: opStop, RunnerVMID: resID, Kind: "stop", Status: "unresolved",
		ProviderKind: store.ProviderKindDirect,
	}
	ledger.onApply = func() {
		obs.mu.Lock()
		obs.vm.Status = "stopped"
		obs.mu.Unlock()
	}
	if _, err := prov.Stop(ctx, scaleset.Action{ID: opStop}, ident, scaleset.IdleProof{EvidenceID: evID, InstanceID: ident.InstanceID, ReservationID: ident.ReservationID, Drained: true, NoActiveJob: true, ObservedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("prov.Stop = %v", err)
	}
	ledger.onApply = nil

	// Destroy requires full DestroyProof + IdleProof + stopped VM; transitions to absent & removes SSH key.
	opDest, _ := store.NewID()
	approvalID, _ := store.NewID()
	if _, err := prov.Destroy(ctx, scaleset.Action{ID: opDest}, ident, scaleset.DestroyProof{}); err == nil {
		t.Fatal("prov.Destroy without DestroyProof must fail")
	}
	ledger.vm.CurrentOperationID = opDest
	ledger.vm.UnknownOutcome = true
	ledger.op = store.RunnerVMOperation{
		ID: opDest, RunnerVMID: resID, Kind: "destroy", Status: "unresolved",
		ProviderKind: store.ProviderKindDirect,
	}
	ledger.onApply = func() {
		ledger.hasState = false
		ledger.state = nil
		obs.mu.Lock()
		obs.getErr = scaleset.ErrNotFound
		obs.mu.Unlock()
	}
	destroyProof := scaleset.DestroyProof{
		IdleProof: scaleset.IdleProof{
			EvidenceID:    evID,
			InstanceID:    ident.InstanceID,
			ReservationID: ident.ReservationID,
			Drained:       true,
			NoActiveJob:   true,
			ObservedAt:    time.Now().UTC(),
		},
		ApprovalID:           approvalID,
		RunnerDeregistered:   true,
		StateReconciled:      true,
		ExpectedConfigDigest: strings.Repeat("b", 40),
	}
	if res, err := prov.Destroy(ctx, scaleset.Action{ID: opDest}, ident, destroyProof); err != nil || res.TerraformEvidence == nil || !res.TerraformEvidence.VMAbsent {
		t.Fatalf("prov.Destroy = (%+v, %v)", res, err)
	}
	ledger.onApply = nil

	// Reconcile edge branches: locked state, encrypted state pullDecryptedState, preflight no-effect, guest locked ErrSettling.
	ledger.op.TerraformApplyStartedAt = nil
	ledger.op.PlanSHA256 = strings.Repeat("1", 64)
	if res, err := prov.Reconcile(ctx, opDest, ident, "destroy", ""); err != nil || res.TerraformPreflightNoEffect == nil {
		t.Fatalf("Reconcile preflight no-effect = (%+v, %v)", res, err)
	}
	startedNow := time.Now().UTC()
	ledger.op.TerraformApplyStartedAt = &startedNow
	ledger.locked = true
	if _, err := prov.Reconcile(ctx, opDest, ident, "destroy", ""); err == nil {
		t.Fatal("Reconcile with locked state must fail")
	}
	ledger.locked = false
	ledger.op.Kind = "clone"
	ledger.hasState = true
	ledger.state = []byte(`{"encrypted_data":"ciphertext"}`)
	obs.getErr = nil
	obs.vm.Status = "stopped"
	obs.vm.Protected = false
	obs.vm.Locked = true
	if _, err := prov.Reconcile(ctx, opDest, ident, "clone", ""); !errors.Is(err, scaleset.ErrSettling) {
		t.Fatalf("Reconcile locked guest = %v, want ErrSettling", err)
	}
	obs.vm.Locked = false
	if res, err := prov.Reconcile(ctx, opDest, ident, "clone", ""); err != nil || res.TerraformEvidence == nil || !res.TerraformEvidence.StateHasVM {
		t.Fatalf("Reconcile encrypted state pullDecryptedState = (%+v, %v)", res, err)
	}

	// 6-goroutine -race stress on Get + Reconcile + validateTerraformOrigin + isEncryptedOpenTofuState.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if _, err := prov.Get(ctx, ident); err != nil {
				t.Errorf("worker %d Get: %v", id, err)
			}
			_, _ = validateTerraformOrigin("https://pve.example.test:8006")
			_ = isEncryptedOpenTofuState([]byte(`{"encrypted_data":"x"}`))
		}(i)
	}
	wg.Wait()
	_ = sha256.Size
	_ = hex.ErrLength
}

func FuzzProvisionOriginAndEncryptedStateW29(f *testing.F) {
	f.Add("https://ci.example.test", `{"encrypted_data":"abc"}`, "/tmp/a", "/tmp/a/b")
	f.Add("http://bad.test", `{"version":4}`, "/tmp/a", "/tmp/other")
	f.Add("https://user@host.test/p", `not-json`, "/", "/")

	f.Fuzz(func(t *testing.T, origin, body, root, cand string) {
		if len(origin) > 256 || len(body) > 1024 || len(root) > 128 || len(cand) > 128 {
			return
		}
		_, _ = validateTerraformOrigin(origin)
		_ = isEncryptedOpenTofuState([]byte(body))
		_ = pathInside(root, cand)
	})
}

func TestProvisionErrorBranchesAndSettleW29(t *testing.T) {
	// TerraformError.Is, Recoverable, IsRecoverableTerraformError, Error.
	var nilErr *TerraformError
	if nilErr.Is(&TerraformError{}) || nilErr.Recoverable() || IsRecoverableTerraformError(nil) {
		t.Fatal("nil TerraformError predicates must be false")
	}
	if IsRecoverableTerraformError(context.Canceled) {
		t.Fatal("context.Canceled must not be recoverable")
	}
	authErr := &TerraformError{Kind: TerraformErrorAuth, Command: "init", ExitCode: 1, Detail: "denied"}
	if !authErr.Is(&TerraformError{Kind: TerraformErrorAuth}) ||
		!authErr.Is(&TerraformError{Kind: TerraformErrorAuth, Command: "init"}) ||
		authErr.Is(&TerraformError{Kind: TerraformErrorStateLock}) ||
		authErr.Is(&TerraformError{Kind: TerraformErrorAuth, Command: "apply"}) ||
		authErr.Is(errors.New("other")) {
		t.Fatal("TerraformError.Is mismatch")
	}
	if !authErr.Recoverable() || !IsRecoverableTerraformError(authErr) {
		t.Fatal("TerraformErrorAuth should be recoverable")
	}
	if (&TerraformError{Kind: TerraformErrorAuth, Err: context.Canceled}).Recoverable() {
		t.Fatal("canceled TerraformError must not be recoverable")
	}
	if (&TerraformError{Kind: TerraformErrorKind("custom_fatal")}).Recoverable() {
		t.Fatal("unknown custom kind must not be recoverable")
	}
	for _, k := range []TerraformErrorKind{
		TerraformErrorStateLock, TerraformErrorTimeout,
		TerraformErrorStateDrift, TerraformErrorExitCode, terraformErrorUnknown,
	} {
		e := &TerraformError{Kind: k, Command: "plan", ExitCode: 1}
		if !e.Recoverable() || e.Error() == "" {
			t.Fatalf("kind %q should be recoverable with message", k)
		}
	}

	// Build provisioner with fast settle poll to exercise Clone/Start/Stop/Destroy/Reconcile/Session errors.
	resID, _ := store.NewID()
	opID, _ := store.NewID()
	evID, _ := store.NewID()
	approvalID, _ := store.NewID()
	tmplDigest := strings.Repeat("a", 64)
	cfgDigest := strings.Repeat("b", 40)
	runID := store.ReservationRunID(resID)
	stateJSON := `{"version":4,"terraform_version":"1.9.0","serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","resources":[{"mode":"managed","type":"mock_vm","name":"runner","instances":[{"attributes":{"id":"vm-100"}}]}]}`
	rt, envDir, _ := w29SetupFakeTofuRuntime(t, stateJSON)

	// Session / runtime guard branches.
	if err := rt.WithSession(context.Background(), "not-a-uuid", func(*TerraformSession) error { return nil }); err == nil {
		t.Fatal("WithSession invalid reservation id must fail")
	}
	if err := rt.WithSession(context.Background(), resID, nil); err == nil {
		t.Fatal("WithSession nil callback must fail")
	}
	_ = rt.WithSession(context.Background(), resID, func(s *TerraformSession) error {
		if _, _, err := s.Plan(context.Background(), "bad-op", filepath.Join(envDir, "missing.tfvars"), false); err == nil {
			t.Fatal("Plan with invalid op must fail")
		}
		if err := s.Apply(context.Background(), filepath.Join(envDir, "missing.plan"), "bad-digest"); err == nil {
			t.Fatal("Apply with bad plan/digest must fail")
		}
		// Valid plan followed by mismatched digest triggers digest check refusal before exec.
		varFile := filepath.Join(s.workspace, "vars.auto.tfvars.json")
		if err := os.WriteFile(varFile, []byte(`{"x":1}`), 0o600); err != nil {
			t.Fatalf("write vars: %v", err)
		}
		planFile, _, err := s.Plan(context.Background(), opID, varFile, false)
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if err := s.Apply(context.Background(), planFile, strings.Repeat("0", 64)); err == nil {
			t.Fatal("Apply with wrong digest must fail")
		}
		return nil
	})
	var nilSess *TerraformSession
	if err := nilSess.Init(context.Background()); err == nil {
		t.Fatal("nil session Init must fail")
	}
	if _, _, err := nilSess.Plan(context.Background(), opID, "", false); err == nil {
		t.Fatal("nil session Plan must fail")
	}
	if err := nilSess.Apply(context.Background(), "", ""); err == nil {
		t.Fatal("nil session Apply must fail")
	}
	if _, err := nilSess.StatePull(context.Background()); err == nil {
		t.Fatal("nil session StatePull must fail")
	}

	keys, err := NewSSHAccessStore(filepath.Join(t.TempDir(), "sshkeys"))
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}
	vmRec := store.RunnerVM{
		ID: resID,
		RunnerVMInput: store.RunnerVMInput{
			Provider: "proxmox", InstanceID: "slot-1", Location: "pve1", Scope: "local",
			Storage: "local-lvm", TemplateID: "tmpl-1", TemplateName: "ra8-linux",
			TemplateDigest: tmplDigest, Name: "ra8-runner-slot-1",
		},
		CreationOperationID: opID,
		CurrentOperationID:  opID,
		UnknownOutcome:      true,
		ExternalRunnerName:  "ra8-runner-slot-1",
	}
	ledger := &w29FakeLedger{
		vm: vmRec, state: []byte(stateJSON), hasState: true, beginOK: true,
		op: store.RunnerVMOperation{
			ID: opID, RunnerVMID: resID, Kind: "clone", Status: "unresolved",
			ProviderKind: store.ProviderKindDirect,
		},
	}
	obs := &w29FakeObserver{
		vm: scaleset.VM{
			Identity: scaleset.Identity{
				InstanceID: "slot-1", Location: "pve1", Scope: "local", Storage: "local-lvm",
				Name: "ra8-runner-slot-1", ReservationID: resID, CreationOperationID: opID, RunID: runID,
			},
			Status: "stopped", ConfigDigest: cfgDigest,
		},
		tmpl:       scaleset.Template{ID: "tmpl-1", Name: "ra8-linux", Template: true, Status: "stopped", Location: "pve1", Scope: "local", ConfigDigest: tmplDigest},
		netPresent: true,
	}
	prof := TerraformRunnerProfile{
		InstanceID: "slot-1", GuestOS: "linux", Name: "ra8-runner-slot-1", RunnerName: "ra8-runner-slot-1",
		TemplateID: "tmpl-1", TemplateName: "ra8-linux", Location: "pve1", Scope: "local", Storage: "local-lvm",
		Network: "vmbr0", Cores: 4, MemoryMB: 4096, UserName: "runner",
	}
	prov, err := NewTerraformRunnerProvisioner(rt, ledger, obs, keys, TerraformRunnerConfig{
		Actor: "controller-w29", ProviderEndpoint: "https://pve.example.test:8006",
		VMResourceType: "mock_vm", VMResourceName: "runner", EndpointVariableName: "provider_endpoint",
		OpenBaoAddress: "https://bao.example.test:8200", OpenBaoKVMount: "secret", OpenBaoSecretPath: "ra8ci/runner",
		Profiles: map[string]TerraformRunnerProfile{"slot-1": prof}, ModuleDirectory: envDir,
		InstanceAllowed: func(id string) bool { return id == "slot-1" },
		BuildVariables: func(in labsupply.TerraformVariablesInput) (map[string]any, error) {
			return map[string]any{"id": in.InstanceID}, nil
		},
		VerifyStateResource: func(_ map[string]json.RawMessage, _ labsupply.TerraformStateVerifyInput) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewTerraformRunnerProvisioner: %v", err)
	}
	prov.postApplySettleTimeout = 40 * time.Millisecond
	prov.postApplySettlePoll = 5 * time.Millisecond

	ctx := context.Background()
	ident := obs.vm.Identity

	// Get invalid identity.
	if _, err := prov.Get(ctx, scaleset.Identity{}); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("Get invalid = %v", err)
	}

	// Clone refusal branches: unknown profile, network absent/err, op mismatch, instance==template, bad template, occupied target.
	cloneSpec := scaleset.CloneSpec{TemplateID: "tmpl-1", TemplateName: "ra8-linux", TemplateDigest: tmplDigest, Target: ident}
	badSpec := cloneSpec
	badSpec.Target.InstanceID = "slot-unknown"
	if _, err := prov.Clone(ctx, scaleset.Action{ID: opID}, badSpec); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("Clone unknown profile = %v", err)
	}
	obs.netPresent = false
	if _, err := prov.Clone(ctx, scaleset.Action{ID: opID}, cloneSpec); err == nil {
		t.Fatal("Clone with absent network must fail")
	}
	obs.netErr = errors.New("net boom")
	if _, err := prov.Clone(ctx, scaleset.Action{ID: opID}, cloneSpec); err == nil {
		t.Fatal("Clone with network error must fail")
	}
	obs.netErr = nil
	obs.netPresent = true
	otherOp, _ := store.NewID()
	if _, err := prov.Clone(ctx, scaleset.Action{ID: otherOp}, cloneSpec); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("Clone op mismatch = %v", err)
	}
	sameIDSpec := cloneSpec
	sameIDSpec.TemplateID = "slot-1"
	if _, err := prov.Clone(ctx, scaleset.Action{ID: opID}, sameIDSpec); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("Clone instance==template = %v", err)
	}
	obs.tmpl.Status = "running"
	if _, err := prov.Clone(ctx, scaleset.Action{ID: opID}, cloneSpec); err == nil {
		t.Fatal("Clone with running template must fail")
	}
	obs.tmpl.Status = "stopped"
	// Occupied target (obs.getErr == nil -> VM already exists).
	if _, err := prov.Clone(ctx, scaleset.Action{ID: opID}, cloneSpec); err == nil {
		t.Fatal("Clone into occupied target must fail")
	}

	// Start/Stop refusal branches.
	obs.vm.Status = "running"
	if _, err := prov.Start(ctx, scaleset.Action{ID: opID}, ident); err == nil {
		t.Fatal("Start on running VM must fail")
	}
	obs.vm.Status = "stopped"
	validIdle := scaleset.IdleProof{EvidenceID: evID, InstanceID: ident.InstanceID, ReservationID: ident.ReservationID, Drained: true, NoActiveJob: true, ObservedAt: time.Now().UTC()}
	if _, err := prov.Stop(ctx, scaleset.Action{ID: opID}, ident, validIdle); err == nil {
		t.Fatal("Stop on stopped VM must fail")
	}

	// Destroy refusal branches: Protected, Locked, running, mismatched ConfigDigest, observer error.
	dProof := scaleset.DestroyProof{
		IdleProof: validIdle, ApprovalID: approvalID,
		RunnerDeregistered: true, StateReconciled: true, ExpectedConfigDigest: cfgDigest,
	}
	obs.vm.Protected = true
	if _, err := prov.Destroy(ctx, scaleset.Action{ID: opID}, ident, dProof); err == nil {
		t.Fatal("Destroy protected VM must fail")
	}
	obs.vm.Protected = false
	obs.vm.Locked = true
	if _, err := prov.Destroy(ctx, scaleset.Action{ID: opID}, ident, dProof); err == nil {
		t.Fatal("Destroy locked VM must fail")
	}
	obs.vm.Locked = false
	obs.vm.Status = "running"
	if _, err := prov.Destroy(ctx, scaleset.Action{ID: opID}, ident, dProof); err == nil {
		t.Fatal("Destroy running VM must fail")
	}
	obs.vm.Status = "stopped"
	obs.vm.ConfigDigest = strings.Repeat("c", 40)
	if _, err := prov.Destroy(ctx, scaleset.Action{ID: opID}, ident, dProof); err == nil {
		t.Fatal("Destroy mismatched digest must fail")
	}
	obs.vm.ConfigDigest = cfgDigest
	obs.getErr = errors.New("pve down")
	if _, err := prov.Destroy(ctx, scaleset.Action{ID: opID}, ident, dProof); err == nil {
		t.Fatal("Destroy observer error must fail")
	}

	// reconcileAfterApply: transient ErrSettling timeout + canceled context.
	startedAt := time.Now().UTC()
	ledger.op = store.RunnerVMOperation{
		ID: opID, RunnerVMID: resID, Kind: "clone", Status: "unresolved",
		ProviderKind: store.ProviderKindTerraform, PlanSHA256: strings.Repeat("9", 64),
		StateIdentitySHA256: terraformRunnerStateIdentity(resID), TerraformApplyStartedAt: &startedAt,
	}
	obs.getErr = nil
	obs.vm.Locked = true
	if _, err := prov.reconcileAfterApply(ctx, opID, ident, "clone"); !errors.Is(err, scaleset.ErrUnknownOutcome) {
		t.Fatalf("reconcileAfterApply timeout = %v, want ErrUnknownOutcome", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := prov.reconcileAfterApply(cctx, opID, ident, "clone"); !errors.Is(err, scaleset.ErrUnknownOutcome) {
		t.Fatalf("reconcileAfterApply canceled = %v, want ErrUnknownOutcome", err)
	}
	// Invalid Reconcile args.
	if _, err := prov.Reconcile(ctx, "bad-id", ident, "clone", ""); err == nil {
		t.Fatal("Reconcile bad id must fail")
	}
	if _, err := prov.Reconcile(ctx, opID, ident, "clone", "task-1"); err == nil {
		t.Fatal("Reconcile non-empty task must fail")
	}
}
