// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

var terraformRunnerVersionPattern = regexp.MustCompile("^[0-9]+[.][0-9]+[.][0-9]+$")

// OpenTofu mints lineage with hashicorp/go-uuid, which formats 16 random bytes
// in the 8-4-4-4-12 shape without RFC 4122 version or variant bits, so only the
// shape and lowercase hex are checked.
var terraformRunnerLineagePattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var terraformRunnerConfigDigestPattern = regexp.MustCompile("^[0-9a-f]{40}$")

// The Terraform module's resource identity and endpoint variable name are the
// integration's own Terraform contract; the runner takes both from config.
var terraformRunnerResourceTypePattern = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_.-]{0,127}$")
var terraformRunnerVariableNamePattern = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,63}$")
var terraformRunnerRunIDPattern = regexp.MustCompile("^[0-9a-f]{16}$")

// TerraformRunnerLedger is the durable boundary shared by the runner
// provisioner and the PostgreSQL control store.
type TerraformRunnerLedger interface {
	GetRunnerVM(context.Context, string) (store.RunnerVM, error)
	ReserveRunnerVM(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error)
	GetRunnerVMOperation(context.Context, string) (store.RunnerVMOperation, error)
	RecordRunnerVMTerraformPlan(context.Context, string, string, int64, string, store.RunnerVMTerraformPlanEvidence) error
	BeginRunnerVMTerraformApply(context.Context, string, string, int64, string, string) (bool, error)
	ReadRunnerVMTerraformState(context.Context, string) ([]byte, bool, error)
	RunnerVMTerraformStateLocked(context.Context, string) (bool, error)
}

// TerraformRunnerProfile contains only reviewed, fixed guest-network settings.
// The registered provider supplies the reviewed topology before any job is admitted.
type TerraformRunnerProfile struct {
	InstanceID   string
	GuestOS      string
	Name         string
	RunnerName   string
	TemplateID   string
	TemplateName string
	Location     string
	Scope        string
	Storage      string
	Network      string
	Cores        int
	MemoryMB     int
	IPv4Address  string
	IPv4Gateway  string
	UserName     string
	Labels       map[string]string
}

// TerraformRunnerConfig contains operator-controlled infrastructure identity
// and one profile for each explicitly allowed disposable instance ID.
type TerraformRunnerConfig struct {
	Actor            string
	ProviderEndpoint string
	// The Terraform module's VM resource and the variable carrying the
	// provider endpoint, both supplied by the integration checkout.
	VMResourceType       string
	VMResourceName       string
	EndpointVariableName string
	OpenBaoAddress       string
	OpenBaoKVMount       string
	OpenBaoSecretPath    string
	Profiles             map[string]TerraformRunnerProfile
	ModuleDirectory      string
	InstanceAllowed      func(string) bool
	BuildVariables       func(labsupply.TerraformVariablesInput) (map[string]any, error)
	VerifyStateResource  func(map[string]json.RawMessage, labsupply.TerraformStateVerifyInput) error
}

// TerraformRunnerProvisioner runs the fixed Terraform module and reconciles
// results against both encrypted PostgreSQL state and independent provider facts.
type TerraformRunnerProvisioner struct {
	runtime interface {
		WithSession(context.Context, string, func(*TerraformSession) error) error
		runnerConfig() TerraformConfig
	}
	ledger   TerraformRunnerLedger
	observer interface {
		Get(context.Context, scaleset.Identity) (scaleset.VM, error)
		GetTemplate(context.Context, string) (scaleset.Template, error)
		NetworkPresent(context.Context, string) (bool, error)
	}
	keys                   *SSHAccessStore
	config                 TerraformRunnerConfig
	postApplySettleTimeout time.Duration
	postApplySettlePoll    time.Duration
}

// NewTerraformRunnerProvisioner rejects incomplete or unapproved runtime wiring.
type terraformVMProvisioner interface {
	Get(context.Context, scaleset.Identity) (scaleset.VM, error)
	Clone(context.Context, scaleset.Action, scaleset.CloneSpec) (scaleset.Result, error)
	Start(context.Context, scaleset.Action, scaleset.Identity) (scaleset.Result, error)
	Stop(context.Context, scaleset.Action, scaleset.Identity, scaleset.IdleProof) (scaleset.Result, error)
	Destroy(context.Context, scaleset.Action, scaleset.Identity, scaleset.DestroyProof) (scaleset.Result, error)
	Reconcile(context.Context, string, scaleset.Identity, string, string) (scaleset.Result, error)
}

var _ terraformVMProvisioner = (*TerraformRunnerProvisioner)(nil)

func NewTerraformRunnerProvisioner(runtime interface {
	WithSession(context.Context, string, func(*TerraformSession) error) error
	runnerConfig() TerraformConfig
}, ledger TerraformRunnerLedger,
	observer interface {
		Get(context.Context, scaleset.Identity) (scaleset.VM, error)
		GetTemplate(context.Context, string) (scaleset.Template, error)
		NetworkPresent(context.Context, string) (bool, error)
	}, keys *SSHAccessStore, config TerraformRunnerConfig) (*TerraformRunnerProvisioner, error) {
	endpoint, err := validateTerraformOrigin(config.ProviderEndpoint)
	if runtime == nil || ledger == nil || observer == nil || keys == nil || err != nil ||
		config.Actor == "" || len(config.Actor) > 256 ||
		strings.TrimSpace(config.OpenBaoAddress) == "" ||
		config.OpenBaoKVMount == "" || config.OpenBaoSecretPath == "" ||
		!terraformRunnerResourceTypePattern.MatchString(config.VMResourceType) ||
		!terraformRunnerResourceTypePattern.MatchString(config.VMResourceName) ||
		!terraformRunnerVariableNamePattern.MatchString(config.EndpointVariableName) ||
		!filepath.IsAbs(config.ModuleDirectory) || len(config.Profiles) == 0 ||
		config.InstanceAllowed == nil || config.BuildVariables == nil || config.VerifyStateResource == nil {
		return nil, errors.New("invalid Terraform runner provisioner configuration")
	}
	moduleInfo, err := os.Lstat(config.ModuleDirectory)
	if err != nil || !moduleInfo.IsDir() || moduleInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("fixed Terraform runner module directory is unavailable")
	}
	config.Profiles = maps.Clone(config.Profiles)
	config.ProviderEndpoint = endpoint
	for instanceID, profile := range config.Profiles {
		if !scaleset.ValidInstanceID(instanceID) || !config.InstanceAllowed(instanceID) ||
			!scaleset.ValidVMName(profile.Name) ||
			!scaleset.ValidInstanceID(profile.TemplateID) || instanceID == profile.TemplateID ||
			!scaleset.ValidVMName(profile.TemplateName) ||
			!scaleset.ValidResourcePart(profile.Location) ||
			!scaleset.ValidResourcePart(profile.Scope) ||
			!scaleset.ValidResourcePart(profile.Storage) ||
			!scaleset.ValidResourcePart(profile.Network) ||
			profile.Cores <= 0 || profile.MemoryMB <= 0 ||
			!scaleset.ValidUserName(profile.UserName) ||
			((profile.IPv4Address != "" || profile.IPv4Gateway != "") &&
				!validRunnerIPv4(profile.IPv4Address, profile.IPv4Gateway)) {
			return nil, errors.New("Terraform runner profile is outside the reviewed disposable policy")
		}
	}
	addresses := make(map[string]string, len(config.Profiles))
	for instanceID, profile := range config.Profiles {
		if _, reservedAsTemplate := config.Profiles[profile.TemplateID]; reservedAsTemplate {
			return nil, errors.New("a runner instance ID cannot also be configured as a clone template")
		}
		if profile.IPv4Address != "" {
			if previous, duplicate := addresses[profile.IPv4Address]; duplicate {
				return nil, fmt.Errorf("runner instances %s and %s share a static address", previous, instanceID)
			}
			addresses[profile.IPv4Address] = instanceID
		}
	}
	return &TerraformRunnerProvisioner{runtime: runtime, ledger: ledger,
		observer: observer, keys: keys, config: config}, nil
}

func validateTerraformOrigin(raw string) (string, error) {
	if strings.TrimSpace(raw) != raw || raw == "" {
		return "", errors.New("empty Terraform provider endpoint")
	}
	// HTTPBackendEnvironment applies the same strict HTTPS-origin policy to its
	// endpoint. Reuse its parser with no credentials by validating URL fields here.
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		personalNetworkHost(u.Hostname()) {
		return "", errors.New("Terraform provider endpoint must be a reviewed HTTPS origin")
	}
	return u.String(), nil
}

func validRunnerIPv4(address, gateway string) bool {
	prefix, prefixErr := netip.ParsePrefix(address)
	gatewayAddress, gatewayErr := netip.ParseAddr(gateway)
	if prefixErr != nil || gatewayErr != nil || prefix.Bits() != 24 ||
		!prefix.Addr().Is4() || !gatewayAddress.Is4() || address != prefix.String() ||
		!prefix.Contains(gatewayAddress) {
		return false
	}
	host := prefix.Addr()
	hostOctet, gatewayOctet := host.As4()[3], gatewayAddress.As4()[3]
	return host.IsPrivate() && gatewayAddress.IsPrivate() && host != gatewayAddress &&
		hostOctet != 0 && hostOctet != 255 && gatewayOctet != 0 && gatewayOctet != 255
}

// Get provides read-only, identity-checked provider observations.
func (p *TerraformRunnerProvisioner) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	if p == nil || p.observer == nil || ctx == nil || !p.validIdentity(identity) {
		return scaleset.VM{}, scaleset.ErrInvalid
	}
	return p.observer.Get(ctx, identity)
}

// Clone creates one immutable Terraform plan and consumes its one-way apply intent.
func (p *TerraformRunnerProvisioner) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	profile, ok := p.config.Profiles[spec.Target.InstanceID]
	if !ok {
		return scaleset.Result{}, scaleset.ErrInvalid
	}
	present, err := p.observer.NetworkPresent(ctx, profile.Network)
	if err != nil {
		return scaleset.Result{}, fmt.Errorf("check runner network %s at %s before clone: %w", profile.Network, profile.Location, err)
	}
	if !present {
		return scaleset.Result{}, fmt.Errorf("network %s is absent at %s; nothing was cloned", profile.Network, profile.Location)
	}
	if spec.Target.CreationOperationID != action.ID {
		return scaleset.Result{}, fmt.Errorf("%w: clone action is not the reservation's creation operation", scaleset.ErrInvalid)
	}
	if spec.Target.InstanceID == spec.TemplateID {
		return scaleset.Result{}, fmt.Errorf("%w: clone target instance equals the template ID", scaleset.ErrInvalid)
	}
	vm, err := p.reservation(ctx, spec.Target)
	if err != nil || vm.TemplateID != spec.TemplateID ||
		vm.TemplateName != spec.TemplateName || vm.TemplateDigest != spec.TemplateDigest {
		return scaleset.Result{}, scaleset.ErrConflict
	}
	template, err := p.observer.GetTemplate(ctx, spec.TemplateID)
	if err != nil || template.ID != profile.TemplateID || template.Name != profile.TemplateName ||
		!template.Template || template.Status != "stopped" || template.Location != profile.Location ||
		template.Scope != profile.Scope || template.ConfigDigest != spec.TemplateDigest ||
		spec.TemplateName != template.Name {
		return scaleset.Result{}, errors.New("runner clone requires the provider's reviewed stopped template")
	}
	// Last before the apply intent is consumed, and the only observation in
	// this method: the other three lifecycle steps each read the provider and
	// refuse on what they see, and a clone into an occupied VMID has to be
	// refused here rather than found by Terraform with the intent spent.
	if err := checkCloneTargetIsFree(ctx, p.Get, spec.Target); err != nil {
		return scaleset.Result{}, err
	}
	return p.apply(ctx, action, vm, "clone", false, false)
}

// Start connects only the isolated, reserved runner NIC while powering up.
func (p *TerraformRunnerProvisioner) Start(ctx context.Context, action scaleset.Action, identity scaleset.Identity) (scaleset.Result, error) {
	vm, err := p.reservation(ctx, identity)
	if err != nil {
		return scaleset.Result{}, err
	}
	observed, err := p.Get(ctx, identity)
	if err != nil || observed.Status != "stopped" || observed.Locked || observed.Protected {
		return scaleset.Result{}, errors.New("runner must be stopped, unlocked, and unprotected before start")
	}
	return p.apply(ctx, action, vm, "start", true, true)
}

// Stop requires fresh cooperative-drain evidence before disconnecting and stopping.
func (p *TerraformRunnerProvisioner) Stop(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	// The same rule Destroy applies, from the same place. Stop and Destroy
	// are the two doors that read cooperative drain evidence, and they used
	// to state the rule separately in terms identical down to the second; two
	// copies of one rule only ever agree until one of them is edited.
	if !validTerraformIdleProof(identity, proof) {
		return scaleset.Result{}, errors.New("Terraform stop requires fresh cooperative drain evidence")
	}
	vm, err := p.reservation(ctx, identity)
	if err != nil {
		return scaleset.Result{}, err
	}
	observed, err := p.Get(ctx, identity)
	if err != nil {
		if errors.Is(err, scaleset.ErrNotFound) || errors.Is(err, scaleset.ErrBillingDisabled) {
			// Guest already deleted out-of-band (for example Spot eviction); converge
			// Stop cleanly without running tofu apply (which would recreate the VM)
			// so the caller can immediately proceed to Destroy.
			return scaleset.Result{
				ProviderTaskID:   "terraform:stop-absent:" + action.ID,
				AlreadySatisfied: true,
			}, nil
		}
		return scaleset.Result{}, errors.New("runner must be running or stopped, unlocked, and unprotected before stop")
	}
	if (observed.Status != "running" && observed.Status != "stopped") || observed.Locked || observed.Protected {
		return scaleset.Result{}, errors.New("runner must be running or stopped, unlocked, and unprotected before stop")
	}
	return p.apply(ctx, action, vm, "stop", false, false)
}

const terraformZeroConfigDigest = "0000000000000000000000000000000000000000"

// Destroy requires deregistration, state reconciliation, idle proof, and separate approval.
func (p *TerraformRunnerProvisioner) Destroy(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	if !validTerraformIdleProof(identity, proof.IdleProof) || !store.ValidID(proof.ApprovalID) ||
		!proof.RunnerDeregistered || !proof.StateReconciled ||
		!terraformRunnerConfigDigestPattern.MatchString(proof.ExpectedConfigDigest) {
		return scaleset.Result{}, errors.New("Terraform destroy requires reviewed runner cleanup evidence")
	}
	observed, err := p.Get(ctx, identity)
	if err != nil {
		if !((errors.Is(err, scaleset.ErrNotFound) || errors.Is(err, scaleset.ErrBillingDisabled)) &&
			proof.ExpectedConfigDigest == terraformZeroConfigDigest) {
			return scaleset.Result{}, fmt.Errorf("read runner before Terraform destroy: %w", err)
		}
	} else {
		if observed.Protected {
			return scaleset.Result{}, errors.New("runner protection flag is enabled before Terraform destroy")
		}
		if observed.Locked {
			return scaleset.Result{}, fmt.Errorf("runner lock %q is held before destroy", observed.Lock)
		}
		if observed.Status != "stopped" {
			return scaleset.Result{}, fmt.Errorf("runner is %s before destroy, not stopped", observed.Status)
		}
		if observed.ConfigDigest != proof.ExpectedConfigDigest {
			return scaleset.Result{}, errors.New("runner configuration changed before Terraform destroy")
		}
	}
	vm, err := p.reservation(ctx, identity)
	if err != nil {
		return scaleset.Result{}, err
	}
	return p.apply(ctx, action, vm, "destroy", false, false)
}

func validTerraformIdleProof(identity scaleset.Identity, proof scaleset.IdleProof) bool {
	now := time.Now()
	return proof.InstanceID == identity.InstanceID && proof.ReservationID == identity.ReservationID &&
		store.ValidID(proof.EvidenceID) && proof.Drained && proof.NoActiveJob &&
		!proof.ObservedAt.IsZero() && !proof.ObservedAt.After(now.Add(time.Second)) &&
		now.Sub(proof.ObservedAt) <= 10*time.Second
}

func (p *TerraformRunnerProvisioner) reservation(ctx context.Context, identity scaleset.Identity) (store.RunnerVM, error) {
	if p == nil || ctx == nil || !p.validIdentity(identity) {
		return store.RunnerVM{}, scaleset.ErrInvalid
	}
	vm, err := p.ledger.GetRunnerVM(ctx, identity.ReservationID)
	if err != nil {
		return store.RunnerVM{}, err
	}
	if vm.ID != identity.ReservationID || vm.InstanceID != identity.InstanceID || vm.Location != identity.Location ||
		vm.Scope != identity.Scope || vm.Storage != identity.Storage || vm.Name != identity.Name ||
		vm.CreationOperationID != identity.CreationOperationID ||
		identity.RunID != store.ReservationRunID(vm.ID) {
		return store.RunnerVM{}, scaleset.ErrConflict
	}
	profile, ok := p.config.Profiles[vm.InstanceID]
	if !ok || profile.Location != vm.Location || profile.Scope != vm.Scope || profile.Storage != vm.Storage ||
		profile.TemplateID != vm.TemplateID || profile.Name != vm.Name || profile.TemplateName != vm.TemplateName {
		return store.RunnerVM{}, errors.New("durable runner reservation differs from its fixed Terraform profile")
	}
	return vm, nil
}

func (p *TerraformRunnerProvisioner) validIdentity(identity scaleset.Identity) bool {
	profile, ok := p.config.Profiles[identity.InstanceID]
	return ok && p.config.InstanceAllowed != nil && p.config.InstanceAllowed(identity.InstanceID) &&
		identity.Name == profile.Name && identity.Location == profile.Location &&
		identity.Scope == profile.Scope && identity.Storage == profile.Storage &&
		store.ValidID(identity.ReservationID) && store.ValidID(identity.CreationOperationID) &&
		terraformRunnerRunIDPattern.MatchString(identity.RunID) &&
		len(identity.Name) > 0 && len(identity.Name) <= 64
}

func (p *TerraformRunnerProvisioner) apply(ctx context.Context, action scaleset.Action,
	vm store.RunnerVM, kind string, started, networkEnabled bool) (scaleset.Result, error) {
	if ctx == nil || action.PriorRequestIssued || !store.ValidID(action.ID) ||
		vm.CurrentOperationID != action.ID || !vm.UnknownOutcome {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: action.ID, Cause: errors.New("operation is not a new durable intent")}
	}
	op, err := p.ledger.GetRunnerVMOperation(ctx, action.ID)
	if err != nil {
		return scaleset.Result{}, err
	}
	if op.RunnerVMID != vm.ID || op.Kind != kind || op.Status != "unresolved" ||
		op.ProviderKind != store.ProviderKindDirect || op.ProviderTaskID != "" {
		return scaleset.Result{}, store.ErrConflict
	}
	runtimeConfig := p.runtime.runnerConfig()
	if !filepath.IsAbs(runtimeConfig.EnvironmentDirectory) {
		return scaleset.Result{}, errors.New("Terraform runner lifecycle requires an absolute environment directory")
	}
	var key SSHAccessKey
	if kind == "clone" {
		key, err = p.keys.Ensure(vm.ID)
	} else {
		key, err = p.keys.Load(vm.ID)
	}
	if err != nil {
		return scaleset.Result{}, err
	}
	profile := p.config.Profiles[vm.InstanceID]
	runID := store.ReservationRunID(vm.ID)
	variables, err := p.config.BuildVariables(p.buildVariablesInput(vm, profile, runID, key.PublicKey, started, networkEnabled))
	if err != nil {
		return scaleset.Result{}, fmt.Errorf("build Terraform variables: %w", err)
	}
	input, err := json.Marshal(variables)
	if err != nil {
		return scaleset.Result{}, errors.New("encode fixed Terraform runner inputs")
	}
	defer clear(input)
	stateIdentity := terraformRunnerStateIdentity(vm.ID)
	err = p.runtime.WithSession(ctx, vm.ID, func(session *TerraformSession) error {
		if err := session.Init(ctx); err != nil {
			return err
		}
		variableFile, err := writeTerraformVariables(session.workspace, action.ID, input)
		if err != nil {
			return err
		}
		moduleSHA, err := terraformModuleDigest(runtimeConfig.EnvironmentDirectory, p.config.ModuleDirectory)
		if err != nil {
			return err
		}
		lockSHA, err := fileSHA256(filepath.Join(runtimeConfig.EnvironmentDirectory, ".terraform.lock.hcl"), 1<<20)
		if err != nil {
			return errors.New("fixed Terraform provider lockfile is unavailable")
		}
		inputSHA, err := fileSHA256(variableFile, 1<<20)
		if err != nil {
			return err
		}
		planFile, digest, err := session.Plan(ctx, action.ID, variableFile, kind == "destroy")
		if err != nil {
			return err
		}
		evidence := store.RunnerVMTerraformPlanEvidence{
			TerraformVersion: runtimeConfig.Version, PlanSHA256: digest,
			ModuleSHA256: moduleSHA, InputSHA256: inputSHA,
			ProviderLockSHA256: lockSHA, StateIdentitySHA256: stateIdentity,
			PreparedAt: time.Now().UTC(),
		}
		if err := p.ledger.RecordRunnerVMTerraformPlan(ctx, p.config.Actor, vm.ID,
			op.Generation, action.ID, evidence); err != nil {
			return err
		}
		begun, err := p.ledger.BeginRunnerVMTerraformApply(ctx, p.config.Actor,
			vm.ID, op.Generation, action.ID, digest)
		if err != nil {
			return err
		}
		if !begun {
			return errors.New("Terraform apply intent was already consumed; reconcile without retry")
		}
		return session.Apply(ctx, planFile, digest)
	})
	if err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: action.ID, Cause: err}
	}
	return p.reconcileAfterApply(ctx, action.ID, scaleset.Identity{
		InstanceID: vm.InstanceID, Location: vm.Location, Scope: vm.Scope, Storage: vm.Storage,
		Name: vm.Name, ReservationID: vm.ID, CreationOperationID: vm.CreationOperationID,
		RunID: runID,
	}, kind)
}

// reconcileAfterApply waits out the provider's eventual-consistency window
// broadcast lag after a synchronous QEMU task completes, without retrying Apply
// or relaxing any permanent marker, pool, node, storage, or bridge refusal.
func (p *TerraformRunnerProvisioner) reconcileAfterApply(ctx context.Context,
	operationID string, identity scaleset.Identity, kind string) (scaleset.Result, error) {
	timeout := p.postApplySettleTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	poll := p.postApplySettlePoll
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		result, err := p.Reconcile(ctx, operationID, identity, kind, "")
		if err == nil {
			return result, nil
		}
		if !transientPostApplyLag(err) || !time.Now().Before(deadline) {
			if errors.Is(err, scaleset.ErrUnknownOutcome) {
				return scaleset.Result{}, err
			}
			return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: operationID, Cause: err}
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: operationID, Cause: ctx.Err()}
		case <-timer.C:
		}
	}
}

func transientPostApplyLag(err error) bool {
	return errors.Is(err, scaleset.ErrUnavailable) ||
		errors.Is(err, scaleset.ErrSettling)
}

// Reconcile never repeats Terraform Apply. It requires the one-way apply intent
// plus unlocked encrypted state and a matching independent provider observation.
func (p *TerraformRunnerProvisioner) Reconcile(ctx context.Context, operationID string,
	identity scaleset.Identity, kind, providerTaskID string) (scaleset.Result, error) {
	if ctx == nil || providerTaskID != "" || !store.ValidID(operationID) {
		return scaleset.Result{}, errors.New("invalid Terraform reconciliation request")
	}
	vm, err := p.reservation(ctx, identity)
	if err != nil {
		return scaleset.Result{}, err
	}
	op, err := p.ledger.GetRunnerVMOperation(ctx, operationID)
	if err != nil {
		return scaleset.Result{}, err
	}
	if op.RunnerVMID != vm.ID || op.Kind != kind || op.Status != "unresolved" {
		return scaleset.Result{}, store.ErrConflict
	}
	if op.TerraformApplyStartedAt == nil {
		if op.ProviderKind == store.ProviderKindDirect && op.PlanSHA256 == "" {
			return scaleset.Result{TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{ObservedAt: time.Now()}}, nil
		}
		if op.ProviderKind == store.ProviderKindTerraform && op.PlanSHA256 != "" &&
			op.StateIdentitySHA256 == terraformRunnerStateIdentity(vm.ID) {
			return scaleset.Result{TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{
				PlanSHA256: op.PlanSHA256, StateIdentitySHA256: op.StateIdentitySHA256, ObservedAt: time.Now()}}, nil
		}
		return scaleset.Result{}, errors.New("Terraform apply status is not safely reconcilable")
	}
	if op.ProviderKind != store.ProviderKindTerraform || op.PlanSHA256 == "" ||
		op.StateIdentitySHA256 != terraformRunnerStateIdentity(vm.ID) {
		return scaleset.Result{}, errors.New("Terraform operation evidence differs from this reservation")
	}
	locked, err := p.ledger.RunnerVMTerraformStateLocked(ctx, vm.ID)
	if err != nil || locked {
		if err != nil {
			return scaleset.Result{}, err
		}
		return scaleset.Result{}, &TerraformError{
			Kind:     TerraformErrorStateLock,
			Command:  "reconcile",
			ExitCode: -1,
			Detail:   "Terraform state lock is still held; outcome remains unknown",
		}
	}
	state, hasState, err := p.ledger.ReadRunnerVMTerraformState(ctx, vm.ID)
	if err != nil {
		return scaleset.Result{}, err
	}
	stateHash := sha256.Sum256([]byte("ra8ci-no-state"))
	hasRunner := false
	if hasState {
		stateHash = sha256.Sum256(state)
		inspectState := state
		if isEncryptedOpenTofuState(state) {
			clear(state)
			inspectState, err = p.pullDecryptedState(ctx, vm.ID)
			if err != nil {
				return scaleset.Result{}, err
			}
		}
		hasRunner, err = terraformStateHasRunner(inspectState, vm, p.config.VMResourceType, p.config.VMResourceName, p.config.VerifyStateResource)
		clear(inspectState)
		if err != nil {
			return scaleset.Result{}, err
		}
	}
	observed, observeErr := p.observer.Get(ctx, identity)
	absent := errors.Is(observeErr, scaleset.ErrNotFound)
	if observeErr != nil && !absent {
		return scaleset.Result{}, observeErr
	}
	if !absent && observed.Locked {
		return scaleset.Result{}, fmt.Errorf("%w: guest remains locked; outcome is not yet reconcilable", scaleset.ErrSettling)
	}
	outcome, err := terraformLifecycleOutcome(kind, hasRunner, absent, observed.Status)
	if err != nil {
		return scaleset.Result{}, err
	}
	// Handle the inherited flag before settling a clone, including after a
	// controller restart between Terraform apply and reconciliation.
	if kind == "clone" && outcome == "succeeded" && observed.Protected {
		protector, ok := p.observer.(interface {
			ClearInheritedProtection(context.Context, scaleset.Identity) error
		})
		if !ok {
			return scaleset.Result{}, errors.New("provider API cannot clear inherited clone protection")
		}
		if err := protector.ClearInheritedProtection(ctx, identity); err != nil {
			return scaleset.Result{}, err
		}
	}
	if kind == "destroy" && outcome == "succeeded" {
		if err := p.keys.Remove(vm.ID); err != nil {
			return scaleset.Result{}, err
		}
		p.removeReservationWorkspace(vm.ID)
	}
	return scaleset.Result{TerraformEvidence: &scaleset.TerraformEvidence{
		Outcome: outcome, PlanSHA256: op.PlanSHA256,
		StateIdentitySHA256:  op.StateIdentitySHA256,
		ReconciliationSHA256: hex.EncodeToString(stateHash[:]),
		StateHasVM:           hasRunner, VMAbsent: absent,
		VMStatus: func() string {
			if absent {
				return ""
			}
			return observed.Status
		}(),
		ObservedAt: time.Now(),
	}}, nil
}

func (p *TerraformRunnerProvisioner) removeReservationWorkspace(reservationID string) {
	if p == nil || p.runtime == nil || !store.ValidID(reservationID) {
		return
	}
	stateDir := filepath.Clean(p.runtime.runnerConfig().StateDirectory)
	if stateDir == "" || stateDir == "." || stateDir == string(filepath.Separator) {
		return
	}
	workspace := filepath.Join(stateDir, reservationID)
	if filepath.Dir(workspace) != stateDir {
		return
	}
	_ = os.RemoveAll(workspace)
}

func isEncryptedOpenTofuState(body []byte) bool {
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return false
	}
	return len(raw["encrypted_data"]) > 0
}

func (p *TerraformRunnerProvisioner) pullDecryptedState(ctx context.Context, reservationID string) ([]byte, error) {
	var pulled []byte
	err := p.runtime.WithSession(ctx, reservationID, func(session *TerraformSession) error {
		if session.workspace != "" {
			if _, statErr := os.Stat(filepath.Join(session.workspace, "tfdata", "terraform.tfstate")); errors.Is(statErr, os.ErrNotExist) {
				if err := session.Init(ctx); err != nil {
					return err
				}
			}
		}
		var err error
		pulled, err = session.StatePull(ctx)
		return err
	})
	if err != nil {
		clear(pulled)
		return nil, err
	}
	return pulled, nil
}

func (p *TerraformRunnerProvisioner) buildVariablesInput(vm store.RunnerVM, profile TerraformRunnerProfile,
	runID, publicKey string, started, networkEnabled bool) labsupply.TerraformVariablesInput {
	return labsupply.TerraformVariablesInput{
		EndpointVariableName: p.config.EndpointVariableName,
		ProviderEndpoint:     p.config.ProviderEndpoint,
		OpenBaoAddress:       p.config.OpenBaoAddress,
		OpenBaoKVMount:       p.config.OpenBaoKVMount,
		OpenBaoSecretPath:    p.config.OpenBaoSecretPath,
		ReservationID:        vm.ID,
		CreationOperationID:  vm.CreationOperationID,
		RunID:                runID,
		InstanceID:           vm.InstanceID,
		TemplateID:           profile.TemplateID,
		TemplateName:         profile.TemplateName,
		Location:             profile.Location,
		Scope:                profile.Scope,
		Storage:              profile.Storage,
		Network:              profile.Network,
		Profile: labsupply.RunnerProfile{
			InstanceID:  profile.InstanceID,
			GuestOS:     profile.GuestOS,
			Name:        profile.Name,
			RunnerName:  profile.RunnerName,
			IPv4Address: profile.IPv4Address,
			IPv4Gateway: profile.IPv4Gateway,
			UserName:    profile.UserName,
			Cores:       profile.Cores,
			MemoryMB:    profile.MemoryMB,
			Labels:      maps.Clone(profile.Labels),
		},
		SSHPublicKey:   publicKey,
		Started:        started,
		NetworkEnabled: networkEnabled,
	}
}
