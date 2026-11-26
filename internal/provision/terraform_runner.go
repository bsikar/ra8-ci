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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"benchci/internal/store"
	"benchci/labsupply"
	"benchci/scaleset"
)

var terraformRunnerVersionPattern = regexp.MustCompile("^[0-9]+[.][0-9]+[.][0-9]+$")

// OpenTofu mints lineage with hashicorp/go-uuid, which formats 16 random bytes
// in the 8-4-4-4-12 shape without RFC 4122 version or variant bits, so only the
// shape and lowercase hex are checked.
var terraformRunnerLineagePattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var terraformRunnerConfigDigestPattern = regexp.MustCompile("^[0-9a-f]{40}$")
var terraformRunnerNodePattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

// The Terraform module's resource identity and endpoint variable name are the
// integration's own Terraform contract; the runner takes both from config.
var terraformRunnerResourceTypePattern = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_.-]{0,127}$")
var terraformRunnerVariableNamePattern = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,63}$")
var terraformRunnerRunIDPattern = regexp.MustCompile("^[0-9a-f]{16}$")

const windowsLifecycleVMID = 9021

func validLifecycleVMID(vmid int) bool {
	return labsupply.VMIDAllowed != nil && labsupply.VMIDAllowed(vmid)
}

const (
	labCIBridge        = "vmbr19"
	labCIGateway       = "10.250.19.1"
	labCIAddressPrefix = "10.250.19."
)

// reviewedRunnerBridges is the closed set of guest bridges a Terraform runner
// profile may name. It stays a literal here, and it is deliberately NOT read
// from operator configuration.
//
// The two checks look alike and answer different questions. This one is an
// admission rule over a reviewed module: a profile is written by review, and
// the literal pair IS the review, so an operator who could widen it could
// place a disposable runner on a network review never saw. The client's
// allowlist is a runtime observation check that must serve any lab an operator
// stands up, so it cannot hardcode this pair without owning a policy that
// belongs to this module.
//
// Both ends still refuse vmbr0 by name, and this set is a subset of any
// allowlist the client would accept. Widening it is a review decision, not a
// deployment one.
var reviewedRunnerBridges = []string{labCIBridge}

func reviewedRunnerBridge(name string) bool {
	return slices.Contains(reviewedRunnerBridges, name)
}

// runnerBridgeSegment is the third octet of the lab network a reviewed bridge
// carries: vmbr19 carries 10.250.19.0/24, the
// pairing every lab script already assumes (scripts/dev/proxmox_lab_ci.sh,
// proxmox_lab_server_runner.sh, prepare_proxmox_lab_windows_template.sh).
//
// It is read out of the bridge name rather than kept in a second table beside
// reviewedRunnerBridges, because a table is a place for the two to disagree: a
// bridge added to the reviewed set without its row would acquire segment zero
// and refuse every address, and a row edited without its bridge would bind a
// segment nothing carries.
func runnerBridgeSegment(bridge string) (byte, bool) {
	if !reviewedRunnerBridge(bridge) {
		return 0, false
	}
	segment, err := strconv.Atoi(strings.TrimPrefix(bridge, "vmbr"))
	if err != nil || segment < 0 || segment > 255 {
		return 0, false
	}
	return byte(segment), true
}

// runnerAddressOnBridge requires a profile's static address to sit on the
// segment its own bridge carries.
//
// validRunnerIPv4 answers a different question. It asks whether an address is
// a lab address at all, and it accepts either segment because it never sees
// which bridge the profile names. That leaves a reviewed profile able to pass
// admission with bridge vmbr19 and an address out of another /24: a guest on
// one segment addressed for the other, which does not fail at the provisioning
// boundary but in the lab, as a runner that never answers.
func runnerAddressOnBridge(bridge, address, gateway string) bool {
	segment, reviewed := runnerBridgeSegment(bridge)
	if !reviewed || !validRunnerIPv4(address, gateway) {
		return false
	}
	prefix, err := netip.ParsePrefix(address)
	if err != nil {
		return false
	}
	return prefix.Addr().As4()[2] == segment
}

// TerraformRunnerLedger is the durable boundary shared by the runner
// provisioner and the PostgreSQL control store.
type TerraformRunnerLedger interface {
	GetRunnerVM(context.Context, string) (store.RunnerVM, error)
	GetRunnerVMByJob(context.Context, int64, string) (store.RunnerVM, error)
	ReserveRunnerVM(context.Context, string, store.RunnerVMInput, time.Time) (store.RunnerVM, bool, error)
	ListActiveRunnerVMIDs(context.Context, string) ([]int, error)
	GetRunnerVMOperation(context.Context, string) (store.RunnerVMOperation, error)
	RecordRunnerVMTerraformPlan(context.Context, string, string, int64, string, store.RunnerVMTerraformPlanEvidence) error
	BeginRunnerVMTerraformApply(context.Context, string, string, int64, string, string) (bool, error)
	ReadRunnerVMTerraformState(context.Context, string) ([]byte, bool, error)
	RunnerVMTerraformStateLocked(context.Context, string) (bool, error)
}

// TerraformRunnerProfile contains only reviewed, fixed guest-network settings.
// A GitHub payload can never select or alter one of these profiles. Bridge is
// checked against reviewedRunnerBridges, not against whatever guest bridges the
// provider was configured with; see that variable for why the two rules
// stay separate.
type TerraformRunnerProfile struct {
	TemplateVMID int
	TemplateName string
	Node         string
	Pool         string
	DatastoreID  string
	Bridge       string
	Cores        int
	MemoryMB     int
	IPv4Address  string
	IPv4Gateway  string
	UserName     string
}

// TerraformRunnerConfig contains operator-controlled infrastructure identity
// and one profile for each explicitly allowed disposable VMID.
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
	Profiles             map[int]TerraformRunnerProfile
	ModuleDirectory      string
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
		GetTemplate(context.Context, int) (scaleset.Template, error)
		BridgePresent(context.Context, string) (bool, error)
		OccupiedVMIDs(context.Context) ([]int, error)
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
		GetTemplate(context.Context, int) (scaleset.Template, error)
		BridgePresent(context.Context, string) (bool, error)
		OccupiedVMIDs(context.Context) ([]int, error)
	}, keys *SSHAccessStore, config TerraformRunnerConfig) (*TerraformRunnerProvisioner, error) {
	endpoint, err := validateTerraformOrigin(config.ProviderEndpoint)
	if runtime == nil || ledger == nil || observer == nil || keys == nil || err != nil ||
		config.Actor == "" || len(config.Actor) > 256 ||
		strings.TrimSpace(config.OpenBaoAddress) == "" ||
		config.OpenBaoKVMount == "" || config.OpenBaoSecretPath == "" ||
		!terraformRunnerResourceTypePattern.MatchString(config.VMResourceType) ||
		!terraformRunnerResourceTypePattern.MatchString(config.VMResourceName) ||
		!terraformRunnerVariableNamePattern.MatchString(config.EndpointVariableName) ||
		!filepath.IsAbs(config.ModuleDirectory) || len(config.Profiles) == 0 {
		return nil, errors.New("invalid Terraform runner provisioner configuration")
	}
	moduleInfo, err := os.Lstat(config.ModuleDirectory)
	if err != nil || !moduleInfo.IsDir() || moduleInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("fixed Terraform runner module directory is unavailable")
	}
	profiles := make(map[int]TerraformRunnerProfile, len(config.Profiles))
	configuredProfileCount := len(config.Profiles)
	for vmid, profile := range config.Profiles {
		if vmid == windowsLifecycleVMID {
			return nil, errors.New("VMID 9021 is reserved for the fixed Windows lifecycle profile")
		}
		profiles[vmid] = profile
	}
	baseVMID := 0
	for vmid := range profiles {
		if baseVMID == 0 || vmid < baseVMID {
			baseVMID = vmid
		}
	}
	base := profiles[baseVMID]
	for vmid := 9020; vmid <= 9039; vmid++ {
		if vmid == windowsLifecycleVMID {
			continue
		}
		profile, exists := profiles[vmid]
		if !exists {
			profile = base
		}
		if !exists {
			profile.IPv4Address = fmt.Sprintf("%s%d/24", labCIAddressPrefix, vmid-8970)
		}
		profiles[vmid] = profile
	}
	if configuredProfileCount == 1 && baseVMID > 9020 && base.IPv4Address == labCIAddressPrefix+"20/24" {
		profile := profiles[baseVMID]
		profile.IPv4Address = fmt.Sprintf("%s%d/24", labCIAddressPrefix, baseVMID-8970)
		profiles[baseVMID] = profile
	}
	config.Profiles = profiles
	config.ProviderEndpoint = endpoint
	for vmid, profile := range config.Profiles {
		if !validLifecycleVMID(vmid) || profile.TemplateVMID != 9001 || profile.TemplateName != "ra8-lab-debian-template" || vmid == profile.TemplateVMID ||
			profile.Node != "pve1" || !terraformRunnerNodePattern.MatchString(profile.Node) || profile.Pool != "ra8-tf-lab" ||
			profile.DatastoreID != "ra8-tf-lab" ||
			profile.Bridge != labCIBridge ||
			profile.Cores != 4 || profile.MemoryMB != 8192 ||
			profile.UserName != "ra8ci" ||
			!runnerAddressOnBridge(profile.Bridge, profile.IPv4Address, profile.IPv4Gateway) {
			return nil, errors.New("Terraform runner profile is outside the reviewed disposable policy")
		}
	}
	addresses := make(map[string]int, len(config.Profiles))
	for vmid, profile := range config.Profiles {
		if _, reservedAsTemplate := config.Profiles[profile.TemplateVMID]; reservedAsTemplate {
			return nil, errors.New("a runner VMID cannot also be configured as a clone template")
		}
		if previous, duplicate := addresses[profile.IPv4Address]; duplicate {
			return nil, fmt.Errorf("runner VMIDs %d and %d share a static address", previous, vmid)
		}
		addresses[profile.IPv4Address] = vmid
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
	host := prefix.Addr().As4()
	if host[0] != 10 || host[1] != 250 || (host[2] != 8 && host[2] != 19) ||
		host[3] < 2 || host[3] > 254 || gatewayAddress.As4()[3] != 1 {
		return false
	}
	return true
}

// Get provides read-only, identity-checked provider observations.
func (p *TerraformRunnerProvisioner) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	if p == nil || p.observer == nil || ctx == nil || !p.validIdentity(identity) {
		return scaleset.VM{}, scaleset.ErrInvalid
	}
	return p.observer.Get(ctx, identity)
}

// Reserve chooses and durably records one Linux lifecycle VMID before any
// clone can be planned. A repeated job attempt returns its prior exact row;
// a competing reservation that wins the selected VMID is a refusal, never a
// silent move to a different slot.
func (p *TerraformRunnerProvisioner) Reserve(ctx context.Context, input store.RunnerVMInput,
	deadline time.Time) (store.RunnerVM, bool, error) {
	if p == nil || ctx == nil || input.ScaleSetID <= 0 || input.JobID == "" {
		return store.RunnerVM{}, false, errors.New("invalid Terraform runner reservation request")
	}
	existing, err := p.ledger.GetRunnerVMByJob(ctx, input.ScaleSetID, input.JobID)
	if err == nil {
		requested := input
		requested.VMID = existing.VMID
		requested.Node = existing.Node
		requested.Pool = existing.Pool
		requested.Storage = existing.Storage
		requested.Name = existing.Name
		requested.TemplateVMID = existing.TemplateVMID
		requested.TemplateName = existing.TemplateName
		requested.TemplateDigest = existing.TemplateDigest
		if !validLifecycleVMID(existing.VMID) || existing.VMID == windowsLifecycleVMID ||
			existing.Node != "pve1" || existing.Pool != "ra8-tf-lab" || existing.Storage != "ra8-tf-lab" ||
			existing.TemplateVMID != 9001 || existing.TemplateName != "ra8-lab-debian-template" ||
			requested != existing.RunnerVMInput {
			return store.RunnerVM{}, false, errors.New("existing runner reservation differs from the reviewed Linux lifecycle")
		}
		return existing, false, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return store.RunnerVM{}, false, err
	}
	vmid, err := p.LowestAvailableVMID(ctx)
	if err != nil {
		return store.RunnerVM{}, false, err
	}
	template, err := p.observer.GetTemplate(ctx, 9001)
	if err != nil || template.VMID != 9001 || template.Name != "ra8-lab-debian-template" ||
		!template.Template || template.Status != "stopped" || template.Node != "pve1" ||
		template.Pool != "ra8-tf-lab" || !terraformRunnerConfigDigestPattern.MatchString(template.ConfigDigest) {
		return store.RunnerVM{}, false, errors.New("runner reservation requires the stopped, protected Debian template 9001")
	}
	profile := p.config.Profiles[vmid]
	input.VMID = vmid
	input.Node = profile.Node
	input.Pool = profile.Pool
	input.Storage = profile.DatastoreID
	input.Name = fmt.Sprintf("ra8-lab-ci-%d", vmid)
	input.TemplateVMID = profile.TemplateVMID
	input.TemplateName = profile.TemplateName
	input.TemplateDigest = template.ConfigDigest
	reserved, created, err := p.ledger.ReserveRunnerVM(ctx, p.config.Actor, input, deadline)
	if err != nil {
		return store.RunnerVM{}, false, err
	}
	if reserved.VMID != vmid || reserved.Node != "pve1" || reserved.Pool != "ra8-tf-lab" ||
		reserved.Storage != "ra8-tf-lab" || reserved.TemplateVMID != 9001 ||
		reserved.TemplateName != "ra8-lab-debian-template" || reserved.TemplateDigest != template.ConfigDigest {
		return store.RunnerVM{}, false, store.ErrConflict
	}
	return reserved, created, nil
}

// Clone creates one immutable Terraform plan and consumes its one-way apply intent.
func (p *TerraformRunnerProvisioner) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	profile, ok := p.config.Profiles[spec.Target.VMID]
	if !ok {
		return scaleset.Result{}, scaleset.ErrInvalid
	}
	present, err := p.observer.BridgePresent(ctx, profile.Bridge)
	if err != nil {
		return scaleset.Result{}, fmt.Errorf("check runner bridge %s on %s before clone: %w", profile.Bridge, profile.Node, err)
	}
	if !present {
		return scaleset.Result{}, fmt.Errorf("bridge %s is absent on %s; nothing was cloned", profile.Bridge, profile.Node)
	}
	if spec.Target.CreationOperationID != action.ID {
		return scaleset.Result{}, fmt.Errorf("%w: clone action is not the reservation's creation operation", scaleset.ErrInvalid)
	}
	if spec.Target.VMID == spec.TemplateVMID {
		return scaleset.Result{}, fmt.Errorf("%w: clone target VMID equals the template VMID", scaleset.ErrInvalid)
	}
	vm, err := p.reservation(ctx, spec.Target)
	if err != nil || vm.TemplateVMID != spec.TemplateVMID ||
		vm.TemplateName != spec.TemplateName || vm.TemplateDigest != spec.TemplateDigest {
		return scaleset.Result{}, scaleset.ErrConflict
	}
	template, err := p.observer.GetTemplate(ctx, spec.TemplateVMID)
	if err != nil || template.VMID != 9001 || template.Name != "ra8-lab-debian-template" ||
		!template.Template || template.Status != "stopped" || template.Node != "pve1" ||
		template.Pool != "ra8-tf-lab" || template.ConfigDigest != spec.TemplateDigest ||
		spec.TemplateName != template.Name {
		return scaleset.Result{}, errors.New("runner clone requires the stopped, protected Debian template 9001")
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
	if err != nil || observed.Status != "running" || observed.Locked || observed.Protected {
		return scaleset.Result{}, errors.New("runner must be running, unlocked, and unprotected before stop")
	}
	return p.apply(ctx, action, vm, "stop", false, false)
}

// Destroy requires deregistration, state reconciliation, idle proof, and separate approval.
func (p *TerraformRunnerProvisioner) Destroy(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	if !validTerraformIdleProof(identity, proof.IdleProof) || !store.ValidID(proof.ApprovalID) ||
		!proof.RunnerDeregistered || !proof.StateReconciled ||
		!terraformRunnerConfigDigestPattern.MatchString(proof.ExpectedConfigDigest) {
		return scaleset.Result{}, errors.New("Terraform destroy requires reviewed runner cleanup evidence")
	}
	observed, err := p.Get(ctx, identity)
	if err != nil {
		return scaleset.Result{}, fmt.Errorf("read runner before Terraform destroy: %w", err)
	}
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
	vm, err := p.reservation(ctx, identity)
	if err != nil {
		return scaleset.Result{}, err
	}
	return p.apply(ctx, action, vm, "destroy", false, false)
}

func validTerraformIdleProof(identity scaleset.Identity, proof scaleset.IdleProof) bool {
	now := time.Now()
	return proof.VMID == identity.VMID && proof.ReservationID == identity.ReservationID &&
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
	if vm.ID != identity.ReservationID || vm.VMID != identity.VMID || vm.Node != identity.Node ||
		vm.Pool != identity.Pool || vm.Storage != identity.Storage || vm.Name != identity.Name ||
		vm.CreationOperationID != identity.CreationOperationID ||
		identity.RunID != fmt.Sprintf("%016x", uint64(vm.WorkflowRunID)) {
		return store.RunnerVM{}, scaleset.ErrConflict
	}
	profile, ok := p.config.Profiles[vm.VMID]
	if !ok || profile.Node != vm.Node || profile.Pool != vm.Pool || profile.DatastoreID != vm.Storage ||
		profile.TemplateVMID != vm.TemplateVMID {
		return store.RunnerVM{}, errors.New("durable runner reservation differs from its fixed Terraform profile")
	}
	return vm, nil
}

func (p *TerraformRunnerProvisioner) validIdentity(identity scaleset.Identity) bool {
	profile, ok := p.config.Profiles[identity.VMID]
	return ok && validLifecycleVMID(identity.VMID) &&
		identity.Name == fmt.Sprintf("ra8-lab-ci-%d", identity.VMID) && identity.Node == profile.Node &&
		identity.Pool == profile.Pool && identity.Storage == profile.DatastoreID &&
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
	if filepath.Base(runtimeConfig.EnvironmentDirectory) != "ra8ci-runner" {
		return scaleset.Result{}, errors.New("Terraform runner lifecycle must use the ra8ci-runner environment")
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
	profile := p.config.Profiles[vm.VMID]
	variables := map[string]any{
		"runner_enabled":              true,
		p.config.EndpointVariableName: p.config.ProviderEndpoint,
		"openbao_address":             p.config.OpenBaoAddress,
		"openbao_kv_mount":            p.config.OpenBaoKVMount,
		"openbao_secret_path":         p.config.OpenBaoSecretPath,
		"runner": map[string]any{
			"reservation_id":        vm.ID,
			"creation_operation_id": vm.CreationOperationID,
			"run_id":                fmt.Sprintf("%016x", uint64(vm.WorkflowRunID)),
			"vm_id":                 vm.VMID,
			"template_vm_id":        profile.TemplateVMID,
			"template_name":         profile.TemplateName,
			"node_name":             profile.Node,
			"pool_id":               profile.Pool,
			"datastore_id":          profile.DatastoreID,
			"bridge":                profile.Bridge,
			"cores":                 profile.Cores,
			"memory_mb":             profile.MemoryMB,
			"ipv4_address":          profile.IPv4Address,
			"ipv4_gateway":          profile.IPv4Gateway,
			"ssh_public_keys":       []string{key.PublicKey},
			"user_name":             profile.UserName,
			"started":               started,
			"network_enabled":       networkEnabled,
		},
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
		VMID: vm.VMID, Node: vm.Node, Pool: vm.Pool, Storage: vm.Storage,
		Name: vm.Name, ReservationID: vm.ID, CreationOperationID: vm.CreationOperationID,
		RunID: fmt.Sprintf("%016x", uint64(vm.WorkflowRunID)),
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

// LowestAvailableVMID selects the first reviewed slot absent from both the
// the provider's cluster and the durable active-reservation ledger. The caller must
// persist the reservation before invoking Clone; the ledger's unique active
// VMID index is the final collision fence if two allocators race.
func (p *TerraformRunnerProvisioner) LowestAvailableVMID(ctx context.Context) (int, error) {
	if p == nil || ctx == nil {
		return 0, errors.New("invalid lifecycle VMID allocation request")
	}
	active, err := p.ledger.ListActiveRunnerVMIDs(ctx, "pve1")
	if err != nil {
		return 0, err
	}
	reserved := make(map[int]struct{}, len(active))
	for _, vmid := range active {
		if !validLifecycleVMID(vmid) {
			continue
		}
		reserved[vmid] = struct{}{}
	}
	occupied, err := p.observer.OccupiedVMIDs(ctx)
	if err != nil {
		return 0, err
	}
	for _, vmid := range occupied {
		if !validLifecycleVMID(vmid) {
			continue
		}
		reserved[vmid] = struct{}{}
	}
	for vmid := 9020; vmid <= 9039; vmid++ {
		if vmid == windowsLifecycleVMID {
			continue
		}
		if _, held := reserved[vmid]; !held {
			if _, reviewed := p.config.Profiles[vmid]; reviewed {
				return vmid, nil
			}
		}
	}
	return 0, errors.New("no free VMID remains in the reviewed lifecycle range")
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
		return scaleset.Result{}, errors.New("Terraform state lock is still held; outcome remains unknown")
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
		hasRunner, err = terraformStateHasRunner(inspectState, vm, p.config.VMResourceType, p.config.VMResourceName)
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
