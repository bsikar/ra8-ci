// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package scaler turns approved GitHub scale-set events into fenced,
// auditable provider VM lifecycle operations. It never executes job content.
package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Options are operator-approved infrastructure facts, never job fields.
// The provider must approve each VM ID and name for disposable use.
type Options struct {
	Actor             string
	ScaleSetID        int64
	Provider          string
	InstanceIDs       []string
	InstanceNames     map[string]string
	RunnerNames       map[string]string
	Location          string
	Scope             string
	Storage           string
	TemplateID        string
	TemplateName      string
	TemplateDigest    string
	CleanupApprovalID string
	MaxReconcileBatch int
	// Repository optionally scopes scale-set lookups, reservations, and
	// reaper queries to a single owner/repository (e.g. "bsikar/ra8-firmware")
	// so repositories sharing a numeric scale_set_id stay isolated.
	Repository string
	// UnclaimedLease is how long a reservation may stay unclaimed while
	// provisioning (clone/boot/bootstrap) before the reaper takes it back.
	// Zero means store.DefaultUnclaimedLease; the reaper needs every
	// reservation to carry a deadline, so there is no "no deadline".
	UnclaimedLease time.Duration
	// PostBootIdleTimeout tightens an online-idle VM's unclaimed deadline once
	// bootstrapped/registered without picking up its job. Zero means
	// store.DefaultPostBootIdleTimeout (2m).
	PostBootIdleTimeout time.Duration
	// OrphanRegisteredGracePeriod is the minimum age since last update before
	// Reconcile probes a claimed registered reservation for absence on both
	// GitHub and the provider. Zero means 5m.
	OrphanRegisteredGracePeriod time.Duration
	// HILAllowedWorkflowRefs optionally lists workflow refs authorized for
	// privileged HIL upload credentials (e.g. refs/heads/main).
	HILAllowedWorkflowRefs []string
	// OnUnclaimedExpired is invoked non-blocking after a cancellation expires
	// an unclaimed reservation so the controller can wake its reaper promptly.
	OnUnclaimedExpired func()
	// MaxCloudVMs optionally caps active (non-released) cloud VMs across all
	// regions before reserving a new VM. Zero disables the cap.
	MaxCloudVMs int
	// HourlyCostUSD is the optional estimated hourly USD rate persisted on each
	// newly reserved cloud VM for spend-ledger accounting. Zero disables rate
	// recording for this handler.
	HourlyCostUSD float64
	// DailySpendCapUSD optionally blocks new cloud VM reservations when rolling
	// 24h cloud spend reaches or exceeds this USD limit. Zero disables.
	DailySpendCapUSD float64
	// MonthlySpendCapUSD optionally blocks new cloud VM reservations when
	// rolling 30d cloud spend reaches or exceeds this USD limit. Zero disables.
	MonthlySpendCapUSD float64
	// MaxConcurrentVMs optionally caps active (non-released) runner VMs on
	// this (Provider, Location) across all repositories before reserving a new
	// VM (for example preventing CPU thrashing on Proxmox nodes). Zero disables.
	MaxConcurrentVMs int
	// MaxRepoConcurrentVMs optionally caps active (non-released) runner VMs
	// for this (Repository, ScaleSetID, Provider) before reserving a new VM.
	// Zero disables.
	MaxRepoConcurrentVMs int
	// OnCloudGuardrailBlocked optionally receives structured log payloads when
	// a cloud concurrency or spend cap blocks a new VM launch.
	OnCloudGuardrailBlocked func(map[string]any)
	// OnConcurrencyGuardrailBlocked optionally receives structured log payloads
	// when MaxConcurrentVMs or MaxRepoConcurrentVMs blocks a new reservation.
	OnConcurrencyGuardrailBlocked func(map[string]any)
	// OnBranchIsolationEvent optionally receives structured log payloads for
	// HIL branch isolation events (branch_isolation_stale_reservation and
	// branch_isolation_deferred).
	OnBranchIsolationEvent func(map[string]any)
	// Now optionally overrides the wall clock for branch-isolation deadline
	// checks in tests. Zero means time.Now().UTC().
	Now func() time.Time
	// OnTerraformQuarantined optionally receives structured log payloads when
	// a recoverable Terraform failure leaves a single reservation quarantined
	// (unknown_outcome=true) instead of terminating the controller process.
	OnTerraformQuarantined func(map[string]any)
}

// unclaimedLease is the configured provisioning lease or the default, never zero.
func (o Options) unclaimedLease() time.Duration {
	if o.UnclaimedLease == 0 {
		return store.DefaultUnclaimedLease
	}
	return o.UnclaimedLease
}

// postBootIdleTimeout is the configured online-idle timeout or the default (2m).
func (o Options) postBootIdleTimeout() time.Duration {
	if o.PostBootIdleTimeout == 0 {
		return store.DefaultPostBootIdleTimeout
	}
	return o.PostBootIdleTimeout
}

// Metadata is independently fetched from trusted GitHub API state.
type Metadata = github.JobMetadata

type MetadataResolver interface {
	Resolve(context.Context, github.Job) (Metadata, error)
}

// Bootstrapper performs post-boot Ansible readiness, then delivers one-use JIT
// configuration through a protected guest channel. Prepare is called only for
// a running guest and must reconcile idempotently by reservation ID after an
// ambiguous response; it must not put JIT bytes in SQL, logs, or argv.
type Bootstrapper interface {
	Prepare(context.Context, store.RunnerVM) (BootstrapReceipt, error)
}

type BootstrapReceipt struct {
	ReservationID      string
	InstanceID         string
	CommitSHA          string
	GuestOS            string
	GuestArchitecture  string
	ServiceAccount     string
	RunnerBinarySHA256 string
	AgentBinarySHA256  string
	ReadinessSHA256    string
	JITConfigSHA256    string
	JITConfigExpiresAt time.Time
	EvidenceID         string
	PreparedAt         time.Time
}

// RunnerObserver independently verifies runner registration and deregistration.
// A durable terminal GitHub completion event proves that the bound runner has
// no active job; the observer never treats registration alone as idle proof.
type RunnerObserver interface {
	Registered(context.Context, store.RunnerVM, github.Job) (RunnerObservation, error)
	DrainAndDeregister(context.Context, store.RunnerVM, github.Job) (RunnerObservation, error)
}

type RunnerObservation struct {
	RunnerID           int64
	RunnerName         string
	EvidenceID         string
	ObservedAt         time.Time
	Drained            bool
	NoActiveJob        bool
	RunnerDeregistered bool
}

// Provisioner is injected: the engine's scale-set seam. The production
// implementation must use approved run-scoped Terraform state and Ansible
// readiness; direct provider control is exercised only by test fixtures
// pending a separate safety review. Its current task id/evidence shape is a
// migration boundary, not a production Terraform interface.
type Provisioner = scaleset.Provider

// ErrHILBranchConflict wraps store.ErrCapacityReached when dispatching a job
// would place conflicting HIL privilege domains (e.g. dev vs main, or two
// distinct HIL workflow refs) onto unclaimed runners in the same scale set.
// Callers must defer the job without overflowing it to another tier.
var ErrHILBranchConflict = fmt.Errorf("%w: HIL branch isolation conflict", store.ErrCapacityReached)

// unclaimedWorkflowRefLister is an optional extension of Ledger that returns
// distinct workflow_ref values of active, unclaimed runner reservations on a
// scale set so HIL-capable scale sets do not launch conflicting privilege
// domains concurrently.
type unclaimedWorkflowRefLister interface {
	ListActiveUnclaimedWorkflowRefs(ctx context.Context, repository string, scaleSetID int64) ([]string, error)
}

// HILDomainsConflict reports whether a runner minted for vmWorkflowRef and a
// job on jobWorkflowRef belong to conflicting HIL privilege domains under
// allowedRefs. Non-HIL refs do not conflict with each other, and identical HIL
// refs do not conflict with each other.
func HILDomainsConflict(allowedRefs []string, vmWorkflowRef, jobWorkflowRef string) bool {
	if len(allowedRefs) == 0 || vmWorkflowRef == "" || jobWorkflowRef == "" {
		return false
	}
	vmHIL := slices.Contains(allowedRefs, vmWorkflowRef)
	jobHIL := slices.Contains(allowedRefs, jobWorkflowRef)
	if !vmHIL && !jobHIL {
		return false
	}
	return !(vmHIL && jobHIL && vmWorkflowRef == jobWorkflowRef)
}

// Ledger commits each operation intent before VMClient is invoked. Store
// implements this interface; tests use the same CAS and replay contract.
type Ledger interface {
	GetRunnerVMByJob(context.Context, int64, string) (store.RunnerVM, error)
	GetRunnerVMByExternalRunner(context.Context, int64, int64, string) (store.RunnerVM, error)
	GetRunnerVM(context.Context, string) (store.RunnerVM, error)
	GetRunnerVMOperation(context.Context, string) (store.RunnerVMOperation, error)
	ReserveRunnerVM(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error)
	BeginRunnerVMOperation(context.Context, string, string, int64, string, store.RunnerVMSafetyEvidence) (store.RunnerVMOperation, error)
	RecordRunnerVMProviderTaskID(context.Context, string, string, int64, string, string) error
	ResolveRunnerVMOperation(context.Context, string, string, int64, string, store.RunnerVMResolution) (store.RunnerVM, error)
	MarkRunnerVMRegistered(context.Context, string, string, int64, int64, string) (store.RunnerVM, error)
	MarkRunnerVMClaimed(context.Context, string, string) (store.RunnerVM, error)
	ExpireUnclaimedRunnerVM(context.Context, string, string) (store.RunnerVM, bool, error)
	MarkRunnerVMDraining(context.Context, string, string, int64) (store.RunnerVM, error)
	ListUnresolvedRunnerVMs(context.Context, int64, int) ([]store.RunnerVM, error)
	ListExpiredUnclaimedRunnerVMs(context.Context, int64, time.Time, int) ([]store.RunnerVM, error)
	RecordRunnerVMBootstrapEvidence(context.Context, string, store.RunnerVMBootstrapEvidence) error
}

type Handler struct {
	config    Options
	ledger    Ledger
	vms       Provisioner
	metadata  MetadataResolver
	bootstrap Bootstrapper
	runners   RunnerObserver
	admission github.Admission
	reserveMu sync.Mutex
}

var _ MetadataResolver = (*github.MetadataResolver)(nil)
var _ github.Handler = (*Handler)(nil)

// repoScopedLedger is an optional extension of Ledger that isolates
// scale_set_id queries by repository.
type repoScopedLedger interface {
	GetRunnerVMByRepoJob(context.Context, string, int64, string) (store.RunnerVM, error)
	GetRunnerVMByRepoExternalRunner(context.Context, string, int64, int64, string) (store.RunnerVM, error)
	ListUnresolvedRunnerVMsForRepo(context.Context, string, int64, int) ([]store.RunnerVM, error)
}

var _ Ledger = (*store.Store)(nil)
var _ repoScopedLedger = (*store.Store)(nil)

// NewHandler fails closed until every external trust boundary has an
// implementation and the disposable VM/template approvals are exact.
func NewHandler(cfg Options, ledger Ledger, vms Provisioner, metadata MetadataResolver, bootstrap Bootstrapper, runners RunnerObserver, admission github.Admission) (*Handler, error) {
	if ledger == nil || vms == nil || metadata == nil || bootstrap == nil || runners == nil || admission == nil ||
		cfg.Actor == "" || len(cfg.Actor) > 256 || cfg.ScaleSetID <= 0 ||
		!scaleset.ValidProviderName(cfg.Provider) ||
		!scaleset.ValidResourcePart(cfg.Location) || !scaleset.ValidResourcePart(cfg.Scope) || !scaleset.ValidResourcePart(cfg.Storage) ||
		!scaleset.ValidInstanceID(cfg.TemplateID) || !scaleset.ValidVMName(cfg.TemplateName) || !digestPattern.MatchString(cfg.TemplateDigest) ||
		!store.ValidID(cfg.CleanupApprovalID) || len(cfg.InstanceIDs) == 0 {
		return nil, errors.New("scaler requires approved infrastructure and trusted service interfaces")
	}
	seen := make(map[string]struct{}, len(cfg.InstanceIDs))
	runnerNames := make(map[string]string, len(cfg.InstanceIDs))
	for _, instanceID := range cfg.InstanceIDs {
		if !scaleset.ValidInstanceID(instanceID) || instanceID == cfg.TemplateID || !scaleset.ValidVMName(cfg.InstanceNames[instanceID]) {
			return nil, errors.New("scaler instance ID is outside disposable reservation pool")
		}
		if _, duplicate := seen[instanceID]; duplicate {
			return nil, errors.New("scaler instance ID allowlist has duplicate")
		}
		seen[instanceID] = struct{}{}
		runnerName := cfg.RunnerNames[instanceID]
		if runnerName == "" {
			runnerName = "runner-" + instanceID
		}
		if !scaleset.ValidVMName(runnerName) {
			return nil, errors.New("scaler runner name is invalid")
		}
		runnerNames[instanceID] = runnerName
	}
	if cfg.MaxReconcileBatch == 0 {
		cfg.MaxReconcileBatch = 64
	}
	if cfg.MaxReconcileBatch < 1 || cfg.MaxReconcileBatch > 1000 {
		return nil, errors.New("scaler reconciliation batch out of range")
	}
	if cfg.PostBootIdleTimeout != 0 && !store.ValidPostBootIdleTimeout(cfg.PostBootIdleTimeout) {
		return nil, errors.New("scaler post-boot idle timeout out of range")
	}
	if cfg.Repository != "" && (len(cfg.Repository) > 512 || !strings.Contains(cfg.Repository, "/") || strings.ContainsAny(cfg.Repository, " \t\r\n")) {
		return nil, errors.New("scaler repository must be owner/repository")
	}
	if !cfg.cloudGuardrailOptions().Valid() {
		return nil, errors.New("scaler cloud guardrail options are out of range")
	}
	if cfg.MaxConcurrentVMs < 0 || cfg.MaxConcurrentVMs > 1000 ||
		cfg.MaxRepoConcurrentVMs < 0 || cfg.MaxRepoConcurrentVMs > 1000 {
		return nil, errors.New("scaler concurrency guardrail options are out of range")
	}
	cfg.InstanceIDs = append([]string(nil), cfg.InstanceIDs...)
	cfg.InstanceNames = maps.Clone(cfg.InstanceNames)
	cfg.RunnerNames = runnerNames
	cfg.HILAllowedWorkflowRefs = append([]string(nil), cfg.HILAllowedWorkflowRefs...)
	return &Handler{config: cfg, ledger: ledger, vms: vms, metadata: metadata, bootstrap: bootstrap, runners: runners, admission: admission}, nil
}

func (h *Handler) Process(ctx context.Context, message github.Message) error {
	if h == nil || ctx == nil || message.ScaleSetID != int(h.config.ScaleSetID) {
		return errors.New("foreign or unconfigured scale-set message")
	}
	completedIDs := make(map[string]struct{})
	for _, job := range message.Completed {
		if provesJobCompleted(job) {
			completedIDs[job.JobID] = struct{}{}
		}
	}
	for _, job := range message.Assigned {
		if _, completed := completedIDs[job.JobID]; completed {
			continue
		}
		if err := h.rejectForeignRepository(job); err != nil {
			logRejectedScalerJob(job, err)
			continue
		}
		if err := h.admission.Allow(ctx, job); err != nil {
			if errors.Is(err, github.ErrJobRejected) {
				logRejectedScalerJob(job, err)
				continue
			}
			return err
		}
		canonical, err := h.canonicalDirectJob(ctx, job)
		if err != nil {
			if errors.Is(err, github.ErrJobRejected) {
				logRejectedScalerJob(job, err)
				continue
			}
			return fmt.Errorf("correlate assigned job %s: %w", job.JobID, err)
		}
		if err := h.assigned(ctx, canonical); err != nil {
			if errors.Is(err, github.ErrJobRejected) {
				logRejectedScalerJob(job, err)
				continue
			}
			if h.quarantineTerraformFailure(ctx, "assigned", canonical.JobID, nil, err) {
				continue
			}
			return fmt.Errorf("assigned job %s: %w", job.JobID, err)
		}
	}
	for _, job := range message.Started {
		if err := h.rejectForeignRepository(job); err != nil {
			logRejectedScalerJob(job, err)
			continue
		}
		canonical := job
		if err := h.admission.Allow(ctx, job); err != nil {
			if !errors.Is(err, github.ErrJobRejected) {
				return err
			}
			_, _, lookupErr := h.lookupRunnerVMForEvent(ctx, job)
			if errors.Is(lookupErr, store.ErrNotFound) {
				logRejectedScalerJob(job, err)
				continue
			}
			if lookupErr != nil {
				return lookupErr
			}
		} else {
			var err error
			canonical, err = h.canonicalDirectJob(ctx, job)
			if err != nil {
				if errors.Is(err, github.ErrJobRejected) {
					logRejectedScalerJob(job, err)
					continue
				}
				return fmt.Errorf("correlate started job %s: %w", job.JobID, err)
			}
		}
		if err := h.started(ctx, canonical); err != nil {
			if errors.Is(err, github.ErrJobRejected) {
				logRejectedScalerJob(job, err)
				continue
			}
			if h.quarantineTerraformFailure(ctx, "started", canonical.JobID, nil, err) {
				continue
			}
			return fmt.Errorf("started job %s: %w", job.JobID, err)
		}
	}
	for _, job := range message.Completed {
		if err := h.rejectForeignRepository(job); err != nil {
			logRejectedScalerJob(job, err)
			continue
		}
		if err := h.admission.Allow(ctx, job); err != nil && !errors.Is(err, github.ErrJobRejected) {
			return err
		}
		canonical, err := h.canonicalDirectJob(ctx, job)
		if err != nil {
			if errors.Is(err, github.ErrJobRejected) {
				logRejectedScalerJob(job, err)
				continue
			}
			return fmt.Errorf("correlate completed job %s: %w", job.JobID, err)
		}
		if err := h.completed(ctx, canonical); err != nil {
			if h.quarantineTerraformFailure(ctx, "completed", canonical.JobID, nil, err) {
				continue
			}
			return fmt.Errorf("completed job %s: %w", job.JobID, err)
		}
	}
	return nil
}

// canonicalDirectJob uses the stable Actions job ID for direct assignments.
// GitHub can replace the scale-set assignment ID when a runner connects.
func (h *Handler) canonicalDirectJob(ctx context.Context, job github.Job) (github.Job, error) {
	if job.RunnerRequestID != 0 || runnerlessCancellation(job) {
		return job, nil
	}
	repo := h.effectiveRepository(job)
	if job.RunnerID > 0 && job.RunnerName != "" {
		if _, err := h.getRunnerVMByExternalRunner(ctx, repo, int64(job.RunnerID), job.RunnerName); err == nil {
			return job, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return job, err
		}
	}
	// Existing reservations addressed by the opaque ID can still settle.
	if _, err := h.getRunnerVMByJob(ctx, repo, job.JobID); err == nil {
		return job, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return job, err
	}
	metadata, err := h.metadata.Resolve(ctx, job)
	if err != nil {
		return job, err
	}
	if metadata.JobID != job.JobID || metadata.WorkflowRunID != job.WorkflowRunID ||
		metadata.Repository != jobFullRepository(job) || metadata.ActionsJobID < 0 {
		return job, errors.New("trusted GitHub metadata does not match the direct assignment")
	}
	if metadata.ActionsJobID > 0 {
		actionsID := "actions:" + strconv.FormatInt(metadata.ActionsJobID, 10)
		if provesJobAssigned(job) {
			existing, err := h.getRunnerVMByJob(ctx, repo, actionsID)
			if err == nil {
				// Coalesce onto the existing actions:<id> reservation only while it
				// remains an unclaimed, non-draining guest that can still pick up a
				// queued job. Once claimed (including by a cross-job dispatch),
				// marked for cleanup, or released, keep the new assignment's JobID
				// so it reserves a fresh VM.
				if !existing.CleanupRequested && existing.State != "released" &&
					existing.State != "registered" && existing.State != "draining" &&
					existing.ClaimedAt == nil {
					job.JobID = actionsID
				}
				return job, nil
			}
			if !errors.Is(err, store.ErrNotFound) {
				return job, err
			}
		}
		job.JobID = actionsID
	}
	return job, nil
}

// Reconcile never invents a successful mutation from a desired VM state. It
// only revisits previously committed intents and their provider task/marker.
func (h *Handler) Reconcile(ctx context.Context, _ github.Statistics) error {
	if h == nil || ctx == nil || h.ledger == nil {
		return errors.New("unconfigured scaler")
	}
	var (
		pending []store.RunnerVM
		err     error
	)
	if h.config.Repository != "" {
		if scoped, ok := h.ledger.(repoScopedLedger); ok {
			pending, err = scoped.ListUnresolvedRunnerVMsForRepo(ctx, h.config.Repository, h.config.ScaleSetID, h.config.MaxReconcileBatch)
		} else {
			pending, err = h.ledger.ListUnresolvedRunnerVMs(ctx, h.config.ScaleSetID, h.config.MaxReconcileBatch)
		}
	} else {
		pending, err = h.ledger.ListUnresolvedRunnerVMs(ctx, h.config.ScaleSetID, h.config.MaxReconcileBatch)
	}
	if err != nil {
		return err
	}
	for _, reservation := range pending {
		if reservation.Provider != "" && reservation.Provider != h.config.Provider {
			continue
		}
		if _, err := h.reconcileOne(ctx, reservation); err != nil {
			res := reservation
			if h.quarantineTerraformFailure(ctx, "reconcile", reservation.JobID, &res, err) {
				continue
			}
			return fmt.Errorf("reconcile reservation %s: %w", reservation.ID, err)
		}
	}
	return h.reconcileOrphanedRegistered(ctx)
}

func (h *Handler) identity(vm store.RunnerVM) (scaleset.Identity, error) {
	if vm.ScaleSetID != h.config.ScaleSetID || vm.Provider != h.config.Provider ||
		vm.Location != h.config.Location || vm.Scope != h.config.Scope || vm.Storage != h.config.Storage ||
		vm.TemplateID != h.config.TemplateID || vm.TemplateName != h.config.TemplateName ||
		vm.TemplateDigest != h.config.TemplateDigest || !containsID(h.config.InstanceIDs, vm.InstanceID) ||
		vm.Name != h.config.InstanceNames[vm.InstanceID] {
		return scaleset.Identity{}, errors.New("durable VM identity differs from current approvals")
	}
	return scaleset.Identity{
		InstanceID: vm.InstanceID, Location: vm.Location, Scope: vm.Scope, Storage: vm.Storage,
		Name: vm.Name, ReservationID: vm.ID, CreationOperationID: vm.CreationOperationID,
		RunID: store.ReservationRunID(vm.ID),
	}, nil
}

func (h *Handler) expectedRunnerName(instanceID string) string {
	if name := h.config.RunnerNames[instanceID]; name != "" {
		return name
	}
	return "runner-" + instanceID
}

func containsID(ids []string, id string) bool {
	for _, allowed := range ids {
		if allowed == id {
			return true
		}
	}
	return false
}

// compatibleRunnerRequestID checks that neither ID is negative and, when both
// sides hold a positive pool request ID, they match identically. Direct
// scale-set assignments carry 0 and correlate by job_id and workflow_run_id.
func compatibleRunnerRequestID(durable, observed int64) bool {
	if durable < 0 || observed < 0 {
		return false
	}
	if durable == 0 || observed == 0 {
		return true
	}
	return durable == observed
}

// jobFullRepository formats the owner/repository pair carried on a scale-set
// message, returning empty if either side is missing.
func jobFullRepository(job github.Job) string {
	if job.Owner == "" || job.Repository == "" {
		return ""
	}
	return job.Owner + "/" + job.Repository
}

func (h *Handler) matchesMessage(vm store.RunnerVM, job github.Job) bool {
	return vm.ScaleSetID == h.config.ScaleSetID && vm.JobID == job.JobID &&
		compatibleRunnerRequestID(vm.RunnerRequestID, job.RunnerRequestID) && vm.WorkflowRunID == job.WorkflowRunID &&
		vm.Repository == jobFullRepository(job) && vm.WorkflowRef == job.WorkflowRef
}

func (h *Handler) effectiveRepository(job github.Job) string {
	if h != nil && h.config.Repository != "" {
		return h.config.Repository
	}
	return jobFullRepository(job)
}

func (h *Handler) rejectForeignRepository(job github.Job) error {
	if h == nil || h.config.Repository == "" {
		return nil
	}
	repo := jobFullRepository(job)
	if repo != h.config.Repository {
		return fmt.Errorf("%w: job repository %q does not match configured %q", github.ErrJobRejected, repo, h.config.Repository)
	}
	return nil
}

func (h *Handler) getRunnerVMByJob(ctx context.Context, repo, jobID string) (store.RunnerVM, error) {
	if repo != "" {
		if scoped, ok := h.ledger.(repoScopedLedger); ok {
			return scoped.GetRunnerVMByRepoJob(ctx, repo, h.config.ScaleSetID, jobID)
		}
	}
	return h.ledger.GetRunnerVMByJob(ctx, h.config.ScaleSetID, jobID)
}

func (h *Handler) getRunnerVMByExternalRunner(ctx context.Context, repo string, runnerID int64, runnerName string) (store.RunnerVM, error) {
	if repo != "" {
		if scoped, ok := h.ledger.(repoScopedLedger); ok {
			return scoped.GetRunnerVMByRepoExternalRunner(ctx, repo, h.config.ScaleSetID, runnerID, runnerName)
		}
	}
	return h.ledger.GetRunnerVMByExternalRunner(ctx, h.config.ScaleSetID, runnerID, runnerName)
}

func (h *Handler) hilDomainsConflict(vmWorkflowRef, jobWorkflowRef string) bool {
	return HILDomainsConflict(h.config.HILAllowedWorkflowRefs, vmWorkflowRef, jobWorkflowRef)
}

func (h *Handler) checkBranchDispatchAdmission(ctx context.Context, repo string, job github.Job) error {
	if len(h.config.HILAllowedWorkflowRefs) == 0 || job.WorkflowRef == "" {
		return nil
	}
	if vmLister, ok := h.ledger.(UnclaimedRunnerVMLister); ok {
		var onStaleReapable func(store.RunnerVM)
		if h.config.OnUnclaimedExpired != nil {
			onStaleReapable = func(store.RunnerVM) { h.config.OnUnclaimedExpired() }
		}
		err := CheckBranchIsolation(ctx, vmLister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: h.config.HILAllowedWorkflowRefs,
			Repository:          repo,
			ScaleSetID:          h.config.ScaleSetID,
			MaxAge:              h.config.unclaimedLease(),
			Now:                 h.config.Now,
			EmitEvent:           h.config.OnBranchIsolationEvent,
			OnStaleReapable:     onStaleReapable,
		}, job)
		if err != nil && errors.Is(err, ErrHILBranchConflict) && h.config.OnBranchIsolationEvent != nil && !MarkBranchIsolationDeferredEmitted(ctx) {
			h.config.OnBranchIsolationEvent(BranchIsolationDeferredPayload(job, err))
		}
		return err
	}
	lister, ok := h.ledger.(unclaimedWorkflowRefLister)
	if !ok {
		return nil
	}
	refs, err := lister.ListActiveUnclaimedWorkflowRefs(ctx, repo, h.config.ScaleSetID)
	if err != nil {
		return fmt.Errorf("check active unclaimed workflow refs: %w", err)
	}
	for _, ref := range refs {
		if h.hilDomainsConflict(ref, job.WorkflowRef) {
			conflictErr := &HILBranchConflictError{
				ConflictingRef: ref,
				JobWorkflowRef: job.WorkflowRef,
				Repository:     repo,
				ScaleSetID:     h.config.ScaleSetID,
			}
			if h.config.OnBranchIsolationEvent != nil && !MarkBranchIsolationDeferredEmitted(ctx) {
				h.config.OnBranchIsolationEvent(BranchIsolationDeferredPayload(job, conflictErr))
			}
			return conflictErr
		}
	}
	return nil
}

func (h *Handler) lookupRunnerVMForEvent(ctx context.Context, job github.Job) (store.RunnerVM, bool, error) {
	repo := h.effectiveRepository(job)
	if job.RunnerID > 0 && job.RunnerName != "" {
		vm, err := h.getRunnerVMByExternalRunner(ctx, repo, int64(job.RunnerID), job.RunnerName)
		if err == nil {
			return vm, true, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return store.RunnerVM{}, false, err
		}
	}
	vm, err := h.getRunnerVMByJob(ctx, repo, job.JobID)
	return vm, false, err
}

func (h *Handler) matchesEvent(vm store.RunnerVM, job github.Job, matchedByRunner bool) bool {
	if !matchedByRunner {
		return h.matchesMessage(vm, job)
	}
	return vm.ScaleSetID == h.config.ScaleSetID && vm.Repository == jobFullRepository(job) &&
		vm.ExternalRunnerID > 0 && vm.ExternalRunnerID == int64(job.RunnerID) &&
		vm.ExternalRunnerName == job.RunnerName && job.JobID != "" &&
		job.WorkflowRunID > 0 && job.WorkflowRef != ""
}

func (h *Handler) jobInput(ctx context.Context, job github.Job, instanceID string) (store.RunnerVMInput, error) {
	metadata, err := h.metadata.Resolve(ctx, job)
	if err != nil {
		return store.RunnerVMInput{}, err
	}
	if job.JobID == "" || job.RunnerRequestID < 0 || job.WorkflowRunID <= 0 ||
		metadata.JobID != job.JobID || metadata.WorkflowRunID != job.WorkflowRunID || metadata.Repository != jobFullRepository(job) || metadata.WorkflowAttempt <= 0 || !digestPattern.MatchString(metadata.CommitSHA) {
		return store.RunnerVMInput{}, errors.New("trusted GitHub metadata does not match scale-set job")
	}
	return store.RunnerVMInput{ScaleSetID: h.config.ScaleSetID, JobID: job.JobID, RunnerRequestID: job.RunnerRequestID,
		WorkflowRunID: job.WorkflowRunID, WorkflowAttempt: metadata.WorkflowAttempt,
		Repository: metadata.Repository, WorkflowRef: job.WorkflowRef, CommitSHA: metadata.CommitSHA,
		Provider: h.config.Provider, InstanceID: instanceID, Location: h.config.Location, Scope: h.config.Scope, Storage: h.config.Storage,
		Name: h.config.InstanceNames[instanceID], TemplateID: h.config.TemplateID,
		TemplateName: h.config.TemplateName, TemplateDigest: h.config.TemplateDigest}, nil
}

func (h *Handler) reservation(ctx context.Context, job github.Job) (store.RunnerVM, error) {
	repo := h.effectiveRepository(job)
	existing, err := h.getRunnerVMByJob(ctx, repo, job.JobID)
	if err == nil {
		if existing.Provider != "" && existing.Provider != h.config.Provider {
			if existing.State == "released" && existing.ClaimedAt == nil {
				// A reaped unclaimed reservation on another provider (e.g. failed primary
				// attempt) must not block overflow-tier reservation now that partial unique
				// indexes exclude state='released' rows (RA8CI-360).
				err = store.ErrNotFound
			} else {
				if !h.matchesMessage(existing, job) {
					return store.RunnerVM{}, errors.New("replayed GitHub job changed immutable VM reservation")
				}
				return existing, nil
			}
		}
		if err == nil {
			input, err := h.jobInput(ctx, job, existing.InstanceID)
			if err != nil || input != existing.RunnerVMInput {
				return store.RunnerVM{}, errors.New("replayed GitHub job changed immutable VM reservation")
			}
			_, err = h.identity(existing)
			return existing, err
		}
	}
	if !errors.Is(err, store.ErrNotFound) {
		return store.RunnerVM{}, err
	}
	if err := h.checkBranchDispatchAdmission(ctx, repo, job); err != nil {
		return store.RunnerVM{}, err
	}
	if h.hasConcurrencyCaps() {
		h.reserveMu.Lock()
		defer h.reserveMu.Unlock()
		if err := h.checkConcurrencyGuardrails(ctx, repo, job); err != nil {
			return store.RunnerVM{}, err
		}
	}
	var capErr error
	for _, instanceID := range h.config.InstanceIDs {
		input, err := h.jobInput(ctx, job, instanceID)
		if err != nil {
			return store.RunnerVM{}, err
		}
		vm, _, err := h.reserveWithGuardrails(ctx, job, input)
		if err == nil {
			return vm, nil
		}
		if errors.Is(err, store.ErrCapacityReached) || errors.Is(err, store.ErrCloudSpendCapReached) {
			capErr = err
			break
		}
		if !errors.Is(err, store.ErrConflict) {
			return store.RunnerVM{}, err
		}
		concurrent, lookupErr := h.getRunnerVMByJob(ctx, repo, job.JobID)
		if lookupErr == nil {
			if concurrent.State == "released" && concurrent.ClaimedAt == nil &&
				concurrent.Provider != "" && concurrent.Provider != h.config.Provider {
				// Historical released unclaimed row on another provider; ErrConflict was on instanceID.
				continue
			}
			if concurrent.RunnerVMInput != input {
				return store.RunnerVM{}, errors.New("concurrent reservation changed job identity")
			}
			return concurrent, nil
		}
		if !errors.Is(lookupErr, store.ErrNotFound) {
			return store.RunnerVM{}, lookupErr
		}
	}
	if capErr != nil {
		return store.RunnerVM{}, capErr
	}
	return store.RunnerVM{}, errors.New("no approved disposable instance is free")
}

func logRejectedScalerJob(job github.Job, err error) {
	if line, mErr := json.Marshal(map[string]any{
		"status":       "job_rejected",
		"kind":         job.Kind,
		"job_id":       job.JobID,
		"workflow_ref": job.WorkflowRef,
		"error":        err.Error(),
	}); mErr == nil {
		_, _ = os.Stderr.Write(append(line, '\n'))
	}
}
