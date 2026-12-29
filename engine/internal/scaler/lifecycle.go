// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func (h *Handler) assigned(ctx context.Context, job github.Job) error {
	if !provesJobAssigned(job) {
		return errors.New("assigned event is not a job-assigned message")
	}
	vm, err := h.reservation(ctx, job)
	if err != nil {
		return err
	}
	NotifySlotReserved(ctx)
	if vm.Provider != "" && vm.Provider != h.config.Provider {
		return nil // reservation belongs to another provider from before/after failover
	}
	if vm.CleanupRequested || vm.State == "released" || store.UnclaimedExpired(vm, time.Now().UTC()) {
		return nil // a late/replayed assignment never revives an expired or completed reservation
	}
	if vm.UnknownOutcome {
		vm, err = h.reconcileOne(ctx, vm)
		if err != nil {
			return err
		}
	}
	if vm.CleanupRequested {
		return nil
	}
	if vm.State == "reserved" {
		vm, err = h.execute(ctx, vm, "clone", store.RunnerVMSafetyEvidence{})
		if err != nil {
			return err
		}
	}
	if vm.State == "stopped" && !vm.CleanupRequested {
		return h.prepareAndStart(ctx, vm)
	}
	if vm.State == "running" && !vm.CleanupRequested {
		if vm.ExternalRunnerID > 0 {
			return nil // this reservation already delivered its runner registration
		}
		return h.bootstrapRunning(ctx, vm)
	}
	if vm.State == "registered" || vm.State == "draining" {
		return nil
	}
	return fmt.Errorf("assigned job has unexpected VM state %q", vm.State)
}

func (h *Handler) prepareAndStart(ctx context.Context, vm store.RunnerVM) error {
	identity, err := h.identity(vm)
	if err != nil {
		return err
	}
	observed, err := h.vms.Get(ctx, identity)
	if err != nil || observed.Status != "stopped" || observed.Locked {
		if err != nil {
			return err
		}
		return errors.New("runner guest is not stable and stopped before start")
	}
	started, err := h.execute(ctx, vm, "start", store.RunnerVMSafetyEvidence{})
	if err != nil {
		return err
	}
	return h.bootstrapRunning(ctx, started)
}

func (h *Handler) bootstrapRunning(ctx context.Context, vm store.RunnerVM) error {
	if vm.State != "running" || vm.UnknownOutcome || vm.CleanupRequested {
		return errors.New("JIT bootstrap requires a reconciled running reservation")
	}
	bootstrapStartedAt := time.Now().UTC()
	receipt, err := h.bootstrap.Prepare(ctx, vm)
	if err != nil {
		if !errors.Is(err, store.ErrUnavailable) && !errors.Is(ctx.Err(), context.Canceled) {
			expireCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			_ = h.expireUnclaimedReservation(expireCtx, vm)
			cancel()
		}
		return fmt.Errorf("post-boot Ansible readiness and JIT bootstrap: %w", err)
	}
	bootstrapCompletedAt := time.Now().UTC()
	now := time.Now()
	// Before the field checks below rather than among them: those hold the
	// receipt to this reservation, and this holds it to this CALL, which is
	// the one thing a receipt replayed from an earlier bootstrap of the same
	// reservation carries wrongly.
	if err := checkPreparationHappenedInThisCall(vm.ID, bootstrapStartedAt, bootstrapCompletedAt, receipt.PreparedAt); err != nil {
		return err
	}
	if receipt.ReservationID != vm.ID || receipt.InstanceID != vm.InstanceID || receipt.CommitSHA != vm.CommitSHA ||
		!store.ValidID(receipt.EvidenceID) || !sha256Pattern.MatchString(receipt.ReadinessSHA256) ||
		!sha256Pattern.MatchString(receipt.RunnerBinarySHA256) || !sha256Pattern.MatchString(receipt.AgentBinarySHA256) ||
		!sha256Pattern.MatchString(receipt.JITConfigSHA256) ||
		(receipt.GuestOS != "linux" && receipt.GuestOS != "windows") ||
		(receipt.GuestArchitecture != "amd64" && receipt.GuestArchitecture != "arm64") ||
		!scaleset.ValidUserName(receipt.ServiceAccount) || receipt.PreparedAt.IsZero() ||
		receipt.PreparedAt.After(now.Add(time.Second)) || now.Sub(receipt.PreparedAt) > 5*time.Minute ||
		!receipt.JITConfigExpiresAt.After(now) {
		return errors.New("JIT bootstrap receipt lacks fresh identity-bound readiness evidence")
	}
	return h.ledger.RecordRunnerVMBootstrapEvidence(ctx, h.config.Actor, store.RunnerVMBootstrapEvidence{
		ReservationID: receipt.ReservationID, InstanceID: receipt.InstanceID, CommitSHA: receipt.CommitSHA,
		GuestOS: receipt.GuestOS, GuestArchitecture: receipt.GuestArchitecture, ServiceAccount: receipt.ServiceAccount,
		RunnerBinarySHA256: receipt.RunnerBinarySHA256, AgentBinarySHA256: receipt.AgentBinarySHA256,
		ReadinessSHA256: receipt.ReadinessSHA256, JITConfigSHA256: receipt.JITConfigSHA256,
		JITConfigExpiresAt: receipt.JITConfigExpiresAt, EvidenceID: receipt.EvidenceID,
		StartedAt: bootstrapStartedAt, CompletedAt: bootstrapCompletedAt, PreparedAt: receipt.PreparedAt,
		PostBootIdleTimeout: h.config.postBootIdleTimeout(),
	})
}

func (h *Handler) started(ctx context.Context, job github.Job) error {
	if !provesRunnerStarted(job) {
		return errors.New("started event is not a job-started message")
	}
	vm, matchedByRunner, err := h.lookupRunnerVMForEvent(ctx, job)
	if err != nil {
		return err
	}
	if vm.Provider != "" && vm.Provider != h.config.Provider {
		if !h.matchesEvent(vm, job, matchedByRunner) {
			return errors.New("started event does not match durable GitHub job")
		}
		return nil
	}
	if _, err := h.identity(vm); err != nil {
		return err
	}
	if !h.matchesEvent(vm, job, matchedByRunner) {
		return errors.New("started event does not match durable GitHub job")
	}
	if err := h.checkRunnerBranchIsolation(ctx, vm, job); err != nil {
		return err
	}
	if vm.CleanupRequested {
		return nil
	}
	if vm.UnknownOutcome {
		vm, err = h.reconcileOne(ctx, vm)
		if err != nil {
			return err
		}
	}
	if vm.State == "registered" {
		if int64(job.RunnerID) != vm.ExternalRunnerID || job.RunnerName != vm.ExternalRunnerName {
			return fmt.Errorf("%w: started message disagrees with durable runner identity", github.ErrJobRejected)
		}
		if vm.ClaimedAt == nil {
			_, err = h.ledger.MarkRunnerVMClaimed(ctx, h.config.Actor, vm.ID)
			return err
		}
		return nil
	}
	if vm.State != "running" || job.RunnerID <= 0 || job.RunnerName == "" {
		return errors.New("started job lacks a running owned runner")
	}
	runnerID, runnerName := int64(job.RunnerID), job.RunnerName
	if vm.ExternalRunnerID > 0 {
		if runnerID != vm.ExternalRunnerID || runnerName != vm.ExternalRunnerName {
			return fmt.Errorf("%w: started message disagrees with minted runner identity", github.ErrJobRejected)
		}
	} else {
		evidence, err := h.runners.Registered(ctx, vm, job)
		if err != nil {
			return err
		}
		if evidence.RunnerID != runnerID || evidence.RunnerName != runnerName ||
			!store.ValidID(evidence.EvidenceID) || !fresh(evidence.ObservedAt, 10*time.Second) {
			return errors.New("independent runner registration does not match the job")
		}
	}
	_, err = h.ledger.MarkRunnerVMRegistered(ctx, h.config.Actor, vm.ID, vm.Generation, runnerID, runnerName)
	if err != nil {
		return err
	}
	_, err = h.ledger.MarkRunnerVMClaimed(ctx, h.config.Actor, vm.ID)
	return err
}

func (h *Handler) completed(ctx context.Context, job github.Job) error {
	// GitHub can cancel an assignment before a runner picks it up. Expire any
	// matching unclaimed reservation right away and wake the unclaimed reaper
	// instead of letting a 30-minute lease sit idle in the scale set.
	if runnerlessCancellation(job) {
		return h.expireCanceledUnclaimed(ctx, job)
	}
	if !provesJobCompleted(job) || job.Result == "" || job.FinishTime.IsZero() || job.FinishTime.After(time.Now().Add(time.Minute)) {
		return errors.New("completed event lacks terminal result or finish time")
	}
	var (
		runnerVM    store.RunnerVM
		hasRunnerVM bool
	)
	repo := h.effectiveRepository(job)
	if job.RunnerID > 0 && job.RunnerName != "" {
		found, err := h.getRunnerVMByExternalRunner(ctx, repo, int64(job.RunnerID), job.RunnerName)
		if err == nil {
			runnerVM = found
			hasRunnerVM = true
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	jobVM, hasJobVM, err := h.lookupRunnerVMByJobID(ctx, job)
	if err != nil {
		return err
	}
	if hasJobVM && isStolenOrUnboundReservation(jobVM, job, runnerVM, hasRunnerVM) {
		if store.UnclaimedReservation(jobVM) {
			if err := h.expireUnclaimedReservation(ctx, jobVM); err != nil {
				return err
			}
		}
		if !hasRunnerVM {
			return nil
		}
	}
	var (
		vm              store.RunnerVM
		matchedByRunner bool
	)
	switch {
	case hasRunnerVM:
		vm = runnerVM
		matchedByRunner = true
	case hasJobVM:
		vm = jobVM
	default:
		return nil // no VM was ever reserved for this job
	}
	if vm.Provider != "" && vm.Provider != h.config.Provider {
		if !h.matchesEvent(vm, job, matchedByRunner) {
			return errors.New("completed event does not match durable GitHub job")
		}
		return nil
	}
	if _, err := h.identity(vm); err != nil {
		return err
	}
	if !h.matchesEvent(vm, job, matchedByRunner) {
		return errors.New("completed event does not match durable GitHub job")
	}
	if vm.State == "released" {
		return nil
	}
	if !vm.CleanupRequested {
		vm, err = h.ledger.MarkRunnerVMDraining(ctx, h.config.Actor, vm.ID, vm.Generation)
		if err != nil {
			return err
		}
	}
	if vm.UnknownOutcome {
		vm, err = h.reconcileOne(ctx, vm)
		if err != nil {
			return err
		}
	}
	if vm.State == "reserved" {
		return errors.New("never-created runner reservation requires operator absence attestation before abandonment")
	}
	if vm.State == "draining" {
		proof, err := h.drainEvidence(ctx, vm, job, false)
		if err != nil {
			return err
		}
		vm, err = h.execute(ctx, vm, "stop", proof)
		if err != nil {
			return err
		}
	}
	if vm.State != "stopped" || !vm.CleanupRequested {
		return fmt.Errorf("completed job has unexpected VM state %q", vm.State)
	}
	proof, err := h.drainEvidence(ctx, vm, job, true)
	if err != nil {
		return err
	}
	_, err = h.execute(ctx, vm, "destroy", proof)
	return err
}

func fresh(observed time.Time, maxAge time.Duration) bool {
	now := time.Now()
	return !observed.IsZero() && !observed.After(now.Add(time.Second)) && now.Sub(observed) <= maxAge
}

func (h *Handler) drainEvidence(ctx context.Context, vm store.RunnerVM, job github.Job, destroy bool) (store.RunnerVMSafetyEvidence, error) {
	evidence, err := h.runners.DrainAndDeregister(ctx, vm, job)
	if err != nil {
		return store.RunnerVMSafetyEvidence{}, err
	}
	if !store.ValidID(evidence.EvidenceID) || !fresh(evidence.ObservedAt, 10*time.Second) || !evidence.Drained || !evidence.NoActiveJob ||
		vm.ExternalRunnerID <= 0 || vm.ExternalRunnerName != h.expectedRunnerName(vm.InstanceID) ||
		evidence.RunnerID != vm.ExternalRunnerID || evidence.RunnerName != vm.ExternalRunnerName {
		return store.RunnerVMSafetyEvidence{}, errors.New("runner drain lacks fresh exact ownership and idle evidence")
	}
	proof := store.RunnerVMSafetyEvidence{EvidenceID: evidence.EvidenceID, ObservedAt: evidence.ObservedAt,
		Drained: true, NoActiveJob: true, RunnerDeregistered: evidence.RunnerDeregistered, ExternalRunnerID: evidence.RunnerID}
	if destroy {
		if !evidence.RunnerDeregistered || !store.ValidID(h.config.CleanupApprovalID) {
			return store.RunnerVMSafetyEvidence{}, errors.New("reviewed deregistration and cleanup approval required")
		}
		identity, err := h.identity(vm)
		if err != nil {
			return store.RunnerVMSafetyEvidence{}, err
		}
		observed, err := h.vms.Get(ctx, identity)
		if err != nil {
			if errors.Is(err, scaleset.ErrNotFound) || errors.Is(err, scaleset.ErrBillingDisabled) {
				proof.ExpectedConfigDigest = "0000000000000000000000000000000000000000"
				proof.ApprovalID = h.config.CleanupApprovalID
				return proof, nil
			}
			return store.RunnerVMSafetyEvidence{}, err
		}
		if observed.Status != "stopped" || observed.Protected || observed.Locked || !digestPattern.MatchString(observed.ConfigDigest) {
			return store.RunnerVMSafetyEvidence{}, errors.New("guest is not safe for reviewed cleanup")
		}
		proof.ExpectedConfigDigest = observed.ConfigDigest
		proof.ApprovalID = h.config.CleanupApprovalID
	}
	return proof, nil
}

func (h *Handler) execute(ctx context.Context, vm store.RunnerVM, kind string, proof store.RunnerVMSafetyEvidence) (store.RunnerVM, error) {
	identity, err := h.identity(vm)
	if err != nil {
		return store.RunnerVM{}, err
	}
	op, err := h.ledger.BeginRunnerVMOperation(ctx, h.config.Actor, vm.ID, vm.Generation, kind, proof)
	if err != nil {
		return store.RunnerVM{}, err
	}
	if op.PriorRequestIssued {
		return h.reconcileOperation(ctx, vm, op)
	}
	action := scaleset.Action{ID: op.ID}
	var result scaleset.Result
	switch kind {
	case "clone":
		result, err = h.vms.Clone(ctx, action, scaleset.CloneSpec{Target: identity, TemplateID: vm.TemplateID, TemplateName: vm.TemplateName, TemplateDigest: vm.TemplateDigest})
	case "start":
		result, err = h.vms.Start(ctx, action, identity)
	case "stop":
		result, err = h.vms.Stop(ctx, action, identity, scaleset.IdleProof{InstanceID: vm.InstanceID, ReservationID: vm.ID,
			EvidenceID: proof.EvidenceID, ObservedAt: proof.ObservedAt, Drained: proof.Drained, NoActiveJob: proof.NoActiveJob})
	case "destroy":
		result, err = h.vms.Destroy(ctx, action, identity, scaleset.DestroyProof{IdleProof: scaleset.IdleProof{InstanceID: vm.InstanceID, ReservationID: vm.ID,
			EvidenceID: proof.EvidenceID, ObservedAt: proof.ObservedAt, Drained: proof.Drained, NoActiveJob: proof.NoActiveJob},
			ApprovalID: proof.ApprovalID, ExpectedConfigDigest: proof.ExpectedConfigDigest,
			RunnerDeregistered: proof.RunnerDeregistered, StateReconciled: true})
	default:
		return store.RunnerVM{}, errors.New("unsupported VM operation")
	}
	var unknown *scaleset.UnknownOutcomeError
	isUnknown := errors.As(err, &unknown)
	if err != nil {
		persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer persistCancel()
		if isUnknown && unknown.ProviderTaskID != "" {
			if recordErr := h.ledger.RecordRunnerVMProviderTaskID(persistCtx, h.config.Actor, vm.ID, op.Generation, op.ID, unknown.ProviderTaskID); recordErr != nil {
				return store.RunnerVM{}, fmt.Errorf("mutation unknown and provider task id not durable: %w", recordErr)
			}
		}
		if !isUnknown && kind == "clone" && op.ProviderKind == store.ProviderKindDirect &&
			op.ProviderTaskID == "" && isDefinitivePreCreationCloneError(err) {
			_, _ = h.resolveDirectPreCreationCloneFailure(persistCtx, vm, op)
		}
		return store.RunnerVM{}, wrapQuarantinedTerraformError(vm, op.ID, kind, err) // committed intent stays unknown; never auto-retry
	}
	// Terraform records its plan after BeginRunnerVMOperation. Validate
	// returned evidence against that durable record before settling.
	if result.TerraformEvidence != nil || result.TerraformPreflightNoEffect != nil {
		current, err := h.ledger.GetRunnerVMOperation(ctx, op.ID)
		if err != nil {
			return store.RunnerVM{}, fmt.Errorf("read Terraform operation after provisioning: %w", err)
		}
		if current.ID != op.ID || current.RunnerVMID != vm.ID || current.Kind != kind ||
			current.Generation != op.Generation || current.Status != "unresolved" {
			return store.RunnerVM{}, errors.New("Terraform operation changed before resolution")
		}
		op = current
	}
	return h.resolveVerified(ctx, vm, op, result)
}

func (h *Handler) reconcileOne(ctx context.Context, vm store.RunnerVM) (store.RunnerVM, error) {
	if !vm.UnknownOutcome || vm.CurrentOperationID == "" {
		return vm, nil
	}
	if _, err := h.identity(vm); err != nil {
		return store.RunnerVM{}, err
	}
	op, err := h.ledger.GetRunnerVMOperation(ctx, vm.CurrentOperationID)
	if err != nil {
		return store.RunnerVM{}, err
	}
	if op.RunnerVMID != vm.ID || op.Generation != vm.Generation || op.Status != "unresolved" {
		return store.RunnerVM{}, errors.New("operation ledger is not fenced to reservation")
	}
	return h.reconcileOperation(ctx, vm, op)
}

func isDefinitivePreCreationCloneError(err error) bool {
	return errors.Is(err, scaleset.ErrUnavailable) ||
		errors.Is(err, scaleset.ErrBillingDisabled) ||
		errors.Is(err, scaleset.ErrDenied) ||
		errors.Is(err, scaleset.ErrInvalid) ||
		errors.Is(err, scaleset.ErrConflict)
}

func (h *Handler) resolveDirectPreCreationCloneFailure(ctx context.Context, vm store.RunnerVM, op store.RunnerVMOperation) (store.RunnerVM, error) {
	evidenceID, err := store.NewID()
	if err != nil {
		return store.RunnerVM{}, err
	}
	resolved, err := h.ledger.ResolveRunnerVMOperation(ctx, h.config.Actor, vm.ID, op.Generation, op.ID,
		store.RunnerVMResolution{
			Outcome:           "failed",
			EvidenceID:        evidenceID,
			Source:            "terraform_preflight",
			ObservedAt:        time.Now().UTC(),
			PostStateVerified: true,
		})
	if err != nil {
		return store.RunnerVM{}, err
	}
	if err := h.expireUnclaimedReservation(ctx, resolved); err != nil {
		return store.RunnerVM{}, err
	}
	return resolved, nil
}

func (h *Handler) reconcileOperation(ctx context.Context, vm store.RunnerVM, op store.RunnerVMOperation) (store.RunnerVM, error) {
	identity, err := h.identity(vm)
	if err != nil {
		return store.RunnerVM{}, err
	}
	result, err := h.vms.Reconcile(ctx, op.ID, identity, op.Kind, op.ProviderTaskID)
	if err != nil {
		if op.ProviderKind == store.ProviderKindDirect &&
			(((op.Kind == "clone" || op.Kind == "start") &&
				(errors.Is(err, scaleset.ErrNotFound) || errors.Is(err, scaleset.ErrBillingDisabled))) ||
				(op.Kind == "clone" && op.ProviderTaskID == "" && errors.Is(err, scaleset.ErrDenied))) {
			if op.ProviderTaskID == "" {
				return h.resolveDirectPreCreationCloneFailure(ctx, vm, op)
			}
			evidenceID, idErr := store.NewID()
			if idErr != nil {
				return store.RunnerVM{}, idErr
			}
			resolved, resErr := h.ledger.ResolveRunnerVMOperation(ctx, h.config.Actor, vm.ID, op.Generation, op.ID,
				store.RunnerVMResolution{
					Outcome:           "failed",
					EvidenceID:        evidenceID,
					Source:            "provider_task_id",
					ObservedAt:        time.Now().UTC(),
					PostStateVerified: true,
				})
			if resErr != nil {
				return store.RunnerVM{}, resErr
			}
			if (errors.Is(err, scaleset.ErrBillingDisabled) || op.Kind == "start") && store.UnclaimedReservation(resolved) {
				_ = h.expireUnclaimedReservation(ctx, resolved)
			}
			return resolved, nil
		}
		return store.RunnerVM{}, wrapQuarantinedTerraformError(vm, op.ID, op.Kind, err)
	}
	return h.resolveVerified(ctx, vm, op, result)
}

func (h *Handler) resolveVerified(ctx context.Context, vm store.RunnerVM, op store.RunnerVMOperation, result scaleset.Result) (store.RunnerVM, error) {
	if proof := result.TerraformPreflightNoEffect; proof != nil {
		now := time.Now()
		if result.TerraformEvidence != nil || result.ProviderTaskID != "" ||
			(op.ProviderKind != store.ProviderKindDirect && op.ProviderKind != store.ProviderKindTerraform) ||
			op.ProviderTaskID != "" || op.TerraformApplyStartedAt != nil ||
			proof.ObservedAt.IsZero() || proof.ObservedAt.After(now.Add(time.Second)) ||
			now.Sub(proof.ObservedAt) > 30*time.Second {
			return store.RunnerVM{}, errors.New("invalid or stale Terraform preflight no-effect evidence")
		}
		if (op.ProviderKind == store.ProviderKindDirect && (op.PlanSHA256 != "" || proof.PlanSHA256 != "" || proof.StateIdentitySHA256 != "")) ||
			(op.ProviderKind == store.ProviderKindTerraform && (op.PlanSHA256 == "" || proof.PlanSHA256 != op.PlanSHA256 || proof.StateIdentitySHA256 != op.StateIdentitySHA256)) {
			return store.RunnerVM{}, errors.New("Terraform preflight evidence does not match the durable plan")
		}
		evidenceID, err := store.NewID()
		if err != nil {
			return store.RunnerVM{}, err
		}
		resolved, err := h.ledger.ResolveRunnerVMOperation(ctx, h.config.Actor, vm.ID, op.Generation, op.ID,
			store.RunnerVMResolution{Outcome: "failed", EvidenceID: evidenceID,
				Source: "terraform_preflight", ObservedAt: proof.ObservedAt, PostStateVerified: true,
				PlanSHA256: proof.PlanSHA256, StateIdentitySHA256: proof.StateIdentitySHA256})
		if err != nil {
			return store.RunnerVM{}, err
		}
		return resolved, errors.New("Terraform preflight failed before any apply was authorized")
	}
	if evidence := result.TerraformEvidence; evidence != nil {
		now := time.Now()
		if result.ProviderTaskID != "" || (evidence.Outcome != "succeeded" && evidence.Outcome != "failed") ||
			op.ProviderKind != store.ProviderKindTerraform || evidence.PlanSHA256 != op.PlanSHA256 ||
			evidence.StateIdentitySHA256 != op.StateIdentitySHA256 ||
			!sha256Pattern.MatchString(evidence.PlanSHA256) ||
			!sha256Pattern.MatchString(evidence.StateIdentitySHA256) ||
			!sha256Pattern.MatchString(evidence.ReconciliationSHA256) ||
			evidence.ObservedAt.IsZero() || evidence.ObservedAt.After(now.Add(time.Second)) ||
			now.Sub(evidence.ObservedAt) > 30*time.Second {
			return store.RunnerVM{}, errors.New("invalid or stale Terraform state evidence")
		}
		evidenceID, err := store.NewID()
		if err != nil {
			return store.RunnerVM{}, err
		}
		resolved, err := h.ledger.ResolveRunnerVMOperation(ctx, h.config.Actor, vm.ID, op.Generation, op.ID,
			store.RunnerVMResolution{Outcome: evidence.Outcome, EvidenceID: evidenceID,
				Source: "terraform_state", ObservedAt: evidence.ObservedAt, PostStateVerified: true,
				PlanSHA256: evidence.PlanSHA256, StateIdentitySHA256: evidence.StateIdentitySHA256,
				ReconciliationSHA256: evidence.ReconciliationSHA256,
				TerraformStateHasVM:  evidence.StateHasVM, TerraformVMAbsent: evidence.VMAbsent,
				TerraformVMStatus: evidence.VMStatus})
		if err != nil {
			return store.RunnerVM{}, err
		}
		if evidence.Outcome == "failed" {
			return resolved, errors.New("Terraform operation was reconciled as having no effect")
		}
		return resolved, nil
	}
	// The resolution_source value "upid" is the historical persisted name;
	// new resolutions write the provider-neutral one (migration 0030).
	source := "provider_task_id"
	if result.ProviderTaskID != "" {
		if err := h.ledger.RecordRunnerVMProviderTaskID(ctx, h.config.Actor, vm.ID, op.Generation, op.ID, result.ProviderTaskID); err != nil {
			return store.RunnerVM{}, fmt.Errorf("verified provider task id not durable: %w", err)
		}
	} else if op.Kind == "clone" && result.AlreadySatisfied && result.VM != nil {
		source = "clone_marker"
	} else {
		return store.RunnerVM{}, errors.New("VM state matched without a verifiable provider task; operator reconciliation required")
	}
	evidenceID, err := store.NewID()
	if err != nil {
		return store.RunnerVM{}, err
	}
	return h.ledger.ResolveRunnerVMOperation(ctx, h.config.Actor, vm.ID, op.Generation, op.ID,
		store.RunnerVMResolution{Outcome: "succeeded", EvidenceID: evidenceID, Source: source,
			ObservedAt: time.Now(), PostStateVerified: true})
}

func (h *Handler) checkRunnerBranchIsolation(ctx context.Context, vm store.RunnerVM, job github.Job) error {
	if !h.hilDomainsConflict(vm.WorkflowRef, job.WorkflowRef) {
		return nil
	}
	if store.UnclaimedReservation(vm) {
		_ = h.expireUnclaimedReservation(ctx, vm)
	}
	emitBranchIsolationPayload(h.config.OnBranchIsolationEvent, map[string]any{
		"event":            "branch_isolation_cross_domain_claim_rejected",
		"vmid":             vm.ID,
		"instance_id":      vm.InstanceID,
		"provider":         vm.Provider,
		"repository":       vm.Repository,
		"scale_set_id":     vm.ScaleSetID,
		"runner_name":      vm.ExternalRunnerName,
		"workflow_ref":     vm.WorkflowRef,
		"job_id":           job.JobID,
		"job_workflow_ref": job.WorkflowRef,
	})
	return fmt.Errorf("%w: runner minted for %q cannot claim job on %q", github.ErrJobRejected, vm.WorkflowRef, job.WorkflowRef)
}

func isStolenOrUnboundReservation(jobVM store.RunnerVM, job github.Job, runnerVM store.RunnerVM, hasRunnerVM bool) bool {
	if hasRunnerVM && jobVM.ID != runnerVM.ID {
		return true
	}
	if !hasRunnerVM && (jobVM.ExternalRunnerID == 0 || jobVM.ExternalRunnerID != int64(job.RunnerID) || jobVM.ExternalRunnerName != job.RunnerName) {
		return true
	}
	return false
}

func (h *Handler) expireUnclaimedReservation(ctx context.Context, vm store.RunnerVM) error {
	if h == nil || h.ledger == nil || !store.UnclaimedReservation(vm) {
		return nil
	}
	_, expired, err := h.ledger.ExpireUnclaimedRunnerVM(ctx, h.config.Actor, vm.ID)
	if err != nil {
		return err
	}
	if expired && h.config.OnUnclaimedExpired != nil {
		h.config.OnUnclaimedExpired()
	}
	return nil
}

func (h *Handler) expireCanceledUnclaimed(ctx context.Context, job github.Job) error {
	if h == nil || h.ledger == nil {
		return nil
	}
	vm, found, err := h.lookupCanceledUnclaimedVM(ctx, job)
	if err != nil {
		return err
	}
	if !found || !store.UnclaimedReservation(vm) {
		return nil
	}
	return h.expireUnclaimedReservation(ctx, vm)
}

func (h *Handler) lookupCanceledUnclaimedVM(ctx context.Context, job github.Job) (store.RunnerVM, bool, error) {
	return h.lookupRunnerVMByJobID(ctx, job)
}

func (h *Handler) lookupRunnerVMByJobID(ctx context.Context, job github.Job) (store.RunnerVM, bool, error) {
	repo := h.effectiveRepository(job)
	if job.JobID != "" {
		vm, err := h.getRunnerVMByJob(ctx, repo, job.JobID)
		if err == nil {
			if vm.Repository == "" || repo == "" || vm.Repository == repo {
				return vm, true, nil
			}
			return store.RunnerVM{}, false, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return store.RunnerVM{}, false, err
		}
	}
	if job.RunnerRequestID != 0 || h.metadata == nil {
		return store.RunnerVM{}, false, nil
	}
	meta, resolveErr := h.metadata.Resolve(ctx, job)
	if resolveErr != nil || meta.ActionsJobID <= 0 {
		return store.RunnerVM{}, false, nil
	}
	vm, err := h.getRunnerVMByJob(ctx, repo, "actions:"+strconv.FormatInt(meta.ActionsJobID, 10))
	if errors.Is(err, store.ErrNotFound) {
		return store.RunnerVM{}, false, nil
	}
	if err != nil {
		return store.RunnerVM{}, false, err
	}
	if vm.Repository != "" && repo != "" && vm.Repository != repo {
		return store.RunnerVM{}, false, nil
	}
	return vm, true, nil
}
