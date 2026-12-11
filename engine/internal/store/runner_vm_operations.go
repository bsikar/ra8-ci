// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"

	"github.com/jackc/pgx/v5"
)

// The persisted runner-VM operation kinds. ProviderKindTerraform marks
// operations the Terraform runner performs. ProviderKindDirect marks
// operations the registered scale-set adapter performs outside Terraform; the
// kind label itself is the integration's persisted value, so the engine
// matches it as data and holds no adapter behavior behind the name.
const (
	// ProviderKindDirect historically persisted as "proxmox"; new rows write
	// the neutral value (migration 0031).
	ProviderKindDirect    = "direct"
	ProviderKindTerraform = "terraform"
)

// BeginRunnerVMOperation commits the external mutation intent first. If an
// unresolved operation already exists it returns the same ID with
// PriorRequestIssued=true; the caller must reconcile, never call the provider again.
func (s *Store) BeginRunnerVMOperation(ctx context.Context, actor, reservationID string, expectedGeneration int64, kind string, proof RunnerVMSafetyEvidence) (RunnerVMOperation, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) || expectedGeneration < 1 {
		return RunnerVMOperation{}, ErrInvalid
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: begin VM intent: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVMOperation{}, ErrNotFound
	}
	if err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: lock VM reservation: %v", ErrUnavailable, err)
	}
	if vm.UnknownOutcome {
		operation, err := getRunnerVMOperation(ctx, tx, vm.CurrentOperationID)
		if err != nil || operation.Kind != kind || operation.Status != "unresolved" {
			return RunnerVMOperation{}, fmt.Errorf("%w: different unresolved VM operation", ErrConflict)
		}
		operation.PriorRequestIssued = true
		return operation, nil
	}
	if vm.Generation != expectedGeneration {
		return RunnerVMOperation{}, fmt.Errorf("%w: stale VM generation", ErrConflict)
	}
	if (kind == "clone" || kind == "start") && vm.CleanupRequested {
		return RunnerVMOperation{}, fmt.Errorf("%w: completed runner cannot be cloned or restarted", ErrConflict)
	}
	if kind == "destroy" && !vm.CleanupRequested {
		return RunnerVMOperation{}, fmt.Errorf("%w: cleanup was not requested", ErrDenied)
	}
	if kind == "clone" && !commitSHA.MatchString(vm.TemplateDigest) {
		return RunnerVMOperation{}, fmt.Errorf("%w: reservation lacks reviewed template digest", ErrDenied)
	}
	_, pending, allowed := runnerVMOperationStates(kind, vm.State)
	if !allowed {
		return RunnerVMOperation{}, fmt.Errorf("%w: cannot %s VM in %s", ErrConflict, kind, vm.State)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: VM safety clock: %v", ErrUnavailable, err)
	}
	if err := validateVMSafety(now, kind, proof); err != nil {
		return RunnerVMOperation{}, err
	}
	if kind == "destroy" && proof.ExternalRunnerID != vm.ExternalRunnerID {
		return RunnerVMOperation{}, ErrDenied
	}
	opID := vm.CreationOperationID
	if kind != "clone" {
		opID, err = NewID()
		if err != nil {
			return RunnerVMOperation{}, fmt.Errorf("%w: operation ID: %v", ErrUnavailable, err)
		}
	}
	nextGeneration := vm.Generation + 1
	_, err = tx.Exec(ctx, `INSERT INTO runner_vm_operations
		(id,runner_vm_id,kind,from_state,pending_state,generation,status,
		safety_evidence_id,safety_observed_at,expected_config_digest,approval_id,
		runner_deregistered,safety_runner_id)
		VALUES ($1,$2,$3,$4,$5,$6,'unresolved',$7,$8,$9,$10,$11,$12)`,
		opID, vm.ID, kind, vm.State, pending, nextGeneration,
		nullable(proof.EvidenceID), nullTime(proof.ObservedAt), nullable(proof.ExpectedConfigDigest),
		nullable(proof.ApprovalID), proof.RunnerDeregistered, nullablePositive(proof.ExternalRunnerID))
	if err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: VM operation was already issued: %v", ErrConflict, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET state=$3,generation=$4,
		unknown_outcome=true,current_operation_id=$5,updated_at=clock_timestamp()
		WHERE id=$1 AND generation=$2 AND unknown_outcome=false`,
		vm.ID, vm.Generation, pending, nextGeneration, opID)
	if err != nil || tag.RowsAffected() != 1 {
		return RunnerVMOperation{}, fmt.Errorf("%w: VM intent CAS: %v", ErrConflict, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm."+kind+".intended", "runner_vm", vm.ID,
		"unresolved", vm.State, pending, "", map[string]any{"operation_id": opID,
			"generation": nextGeneration, "evidence_id": proof.EvidenceID}); err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: audit VM intent: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: commit VM intent: %v", ErrUnavailable, err)
	}
	return RunnerVMOperation{ID: opID, RunnerVMID: vm.ID, Kind: kind,
		FromState: vm.State, PendingState: pending, Generation: nextGeneration,
		Status: "unresolved"}, nil
}

func getRunnerVMOperation(ctx context.Context, tx pgx.Tx, operationID string) (RunnerVMOperation, error) {
	var op RunnerVMOperation
	var providerTaskID, providerKind, terraformVersion, planSHA, moduleSHA, inputSHA, providerLockSHA, stateIdentitySHA, reconciliationSHA sql.NullString
	var terraformApplyStartedAt sql.NullTime
	err := tx.QueryRow(ctx, `SELECT id::text,runner_vm_id::text,kind,from_state,pending_state,
		generation,status,provider_task_id,provider_kind,terraform_version,plan_sha256,module_sha256,input_sha256,
		provider_lock_sha256,state_identity_sha256,reconciliation_sha256,terraform_apply_started_at FROM runner_vm_operations WHERE id=$1`, operationID).
		Scan(&op.ID, &op.RunnerVMID, &op.Kind, &op.FromState, &op.PendingState,
			&op.Generation, &op.Status, &providerTaskID, &providerKind, &terraformVersion, &planSHA,
			&moduleSHA, &inputSHA, &providerLockSHA, &stateIdentitySHA, &reconciliationSHA, &terraformApplyStartedAt)
	op.ProviderTaskID = providerTaskID.String
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVMOperation{}, ErrNotFound
	}
	op.ProviderKind, op.TerraformVersion = providerKind.String, terraformVersion.String
	op.PlanSHA256, op.ModuleSHA256, op.InputSHA256, op.ProviderLockSHA256, op.StateIdentitySHA256 = planSHA.String, moduleSHA.String, inputSHA.String, providerLockSHA.String, stateIdentitySHA.String
	if err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: VM operation lookup: %v", ErrUnavailable, err)
	}
	op.ReconciliationSHA256 = reconciliationSHA.String
	if terraformApplyStartedAt.Valid {
		startedAt := terraformApplyStartedAt.Time
		op.TerraformApplyStartedAt = &startedAt
	}
	return op, nil
}

func (s *Store) GetRunnerVMOperation(ctx context.Context, operationID string) (RunnerVMOperation, error) {
	if s == nil || s.pool == nil || !ValidID(operationID) {
		return RunnerVMOperation{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVMOperation{}, fmt.Errorf("%w: begin VM operation lookup: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return getRunnerVMOperation(ctx, tx, operationID)
}

// RecordRunnerVMTerraformPlan binds an immutable saved plan and its execution inputs
// to the one unresolved VM operation before Terraform apply is allowed.
func (s *Store) RecordRunnerVMTerraformPlan(ctx context.Context, actor, reservationID string, expectedGeneration int64, operationID string, evidence RunnerVMTerraformPlanEvidence) error {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 ||
		!ValidID(reservationID) || !ValidID(operationID) || expectedGeneration < 1 ||
		!runnerVMTerraformVersion.MatchString(evidence.TerraformVersion) ||
		!runnerVMHexSHA256.MatchString(evidence.PlanSHA256) ||
		!runnerVMHexSHA256.MatchString(evidence.ModuleSHA256) ||
		!runnerVMHexSHA256.MatchString(evidence.InputSHA256) ||
		!runnerVMHexSHA256.MatchString(evidence.ProviderLockSHA256) ||
		!runnerVMHexSHA256.MatchString(evidence.StateIdentitySHA256) {
		return ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin Terraform plan evidence: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var generation int64
	var currentID sql.NullString
	var unknown bool
	err = tx.QueryRow(ctx, `SELECT generation,current_operation_id::text,unknown_outcome
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID).Scan(&generation, &currentID, &unknown)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: lock VM plan evidence: %v", ErrUnavailable, err)
	}
	if generation != expectedGeneration || !unknown || !currentOperationIs(currentID, operationID) {
		return ErrConflict
	}
	op, err := getRunnerVMOperation(ctx, tx, operationID)
	if err != nil {
		return err
	}
	if op.RunnerVMID != reservationID || op.Status != "unresolved" || op.Generation != generation {
		return ErrConflict
	}
	if op.ProviderKind == ProviderKindTerraform {
		if op.TerraformVersion == evidence.TerraformVersion && op.PlanSHA256 == evidence.PlanSHA256 &&
			op.ModuleSHA256 == evidence.ModuleSHA256 && op.InputSHA256 == evidence.InputSHA256 &&
			op.ProviderLockSHA256 == evidence.ProviderLockSHA256 && op.StateIdentitySHA256 == evidence.StateIdentitySHA256 {
			return nil
		}
		return fmt.Errorf("%w: Terraform plan evidence changed for operation", ErrConflict)
	}
	if op.ProviderKind != ProviderKindDirect || op.ProviderTaskID != "" {
		return ErrConflict
	}
	var databaseNow time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		return fmt.Errorf("%w: Terraform plan clock: %v", ErrUnavailable, err)
	}
	if evidence.PreparedAt.IsZero() || evidence.PreparedAt.After(databaseNow.Add(time.Second)) || databaseNow.Sub(evidence.PreparedAt) > 30*time.Second {
		return ErrDenied
	}
	_, err = tx.Exec(ctx, `UPDATE runner_vm_operations SET provider_kind='terraform',
		terraform_version=$2,plan_sha256=$3,module_sha256=$4,input_sha256=$5,
		provider_lock_sha256=$6,state_identity_sha256=$7
		WHERE id=$1 AND status='unresolved' AND provider_kind IN ('direct','proxmox') AND provider_task_id IS NULL`,
		operationID, evidence.TerraformVersion, evidence.PlanSHA256, evidence.ModuleSHA256,
		evidence.InputSHA256, evidence.ProviderLockSHA256, evidence.StateIdentitySHA256)
	if err != nil {
		return fmt.Errorf("%w: record Terraform plan evidence: %v", ErrUnavailable, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.terraform.plan_prepared", "runner_vm",
		reservationID, "unresolved", "", "", "", map[string]any{
			"operation_id": operationID, "terraform_version": evidence.TerraformVersion,
			"plan_sha256": evidence.PlanSHA256, "module_sha256": evidence.ModuleSHA256,
			"input_sha256": evidence.InputSHA256, "provider_lock_sha256": evidence.ProviderLockSHA256,
			"state_identity_sha256": evidence.StateIdentitySHA256}); err != nil {
		return fmt.Errorf("%w: audit Terraform plan evidence: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit Terraform plan evidence: %v", ErrUnavailable, err)
	}
	return nil
}

// BeginRunnerVMTerraformApply commits a one-way apply intent for the exact
// immutable plan. The caller may invoke Terraform only when this returns true.
// A false result means an earlier process may already have invoked apply and
// the only safe next action is provider/state reconciliation.
func (s *Store) BeginRunnerVMTerraformApply(ctx context.Context, actor, reservationID string, expectedGeneration int64, operationID, planSHA256 string) (bool, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) ||
		!ValidID(operationID) || expectedGeneration < 1 || !runnerVMHexSHA256.MatchString(planSHA256) {
		return false, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: begin Terraform apply intent: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var generation int64
	var currentID sql.NullString
	var unknown bool
	if err := tx.QueryRow(ctx, `SELECT generation,current_operation_id::text,unknown_outcome
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID).Scan(&generation, &currentID, &unknown); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, fmt.Errorf("%w: lock Terraform apply intent: %v", ErrUnavailable, err)
	}
	if generation != expectedGeneration || !currentOperationIs(currentID, operationID) || !unknown {
		return false, ErrConflict
	}
	op, err := getRunnerVMOperation(ctx, tx, operationID)
	if err != nil {
		return false, err
	}
	if op.RunnerVMID != reservationID || op.Generation != generation || op.Status != "unresolved" ||
		op.ProviderKind != ProviderKindTerraform || op.PlanSHA256 != planSHA256 || op.PlanSHA256 == "" {
		return false, ErrConflict
	}
	if op.TerraformApplyStartedAt != nil {
		if err := tx.Commit(ctx); err != nil {
			return false, fmt.Errorf("%w: commit Terraform apply replay: %v", ErrUnavailable, err)
		}
		return false, nil
	}
	var databaseNow time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		return false, fmt.Errorf("%w: Terraform apply clock: %v", ErrUnavailable, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vm_operations SET terraform_apply_started_at=$3
		WHERE id=$1 AND generation=$2 AND status='unresolved' AND provider_kind='terraform'
		AND plan_sha256=$4 AND terraform_apply_started_at IS NULL`,
		operationID, expectedGeneration, databaseNow, planSHA256)
	if err != nil || tag.RowsAffected() != 1 {
		return false, fmt.Errorf("%w: commit Terraform apply intent: %v", ErrConflict, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.terraform.apply_intended", "runner_vm",
		reservationID, "unresolved", "planned", "apply_intended", "", map[string]any{
			"operation_id": operationID, "plan_sha256": planSHA256}); err != nil {
		return false, fmt.Errorf("%w: audit Terraform apply intent: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("%w: commit Terraform apply intent: %v", ErrUnavailable, err)
	}
	return true, nil
}

// RecordRunnerVMProviderTaskID binds the provider task id to the one unresolved intent.
// A lost provider task id leaves the operation unknown rather than authorizing a retry.
// currentOperationIs reports whether a reservation's current operation is
// the named one. A resolved reservation holds NULL there, which must read
// as "some other operation" (a conflict the caller can act on), never as a
// scan failure reported as the database being unavailable.
func currentOperationIs(current sql.NullString, operationID string) bool {
	return current.Valid && current.String == operationID
}

func (s *Store) RecordRunnerVMProviderTaskID(ctx context.Context, actor, reservationID string, expectedGeneration int64, operationID, providerTaskID string) error {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) ||
		// The provider task id is opaque here; only the persisted length bound
		// (the runner_vms table CHECK) is mirrored. Format validation lives with
		// the adapter that produced it.
		!ValidID(operationID) || expectedGeneration < 1 || len(providerTaskID) < 6 || len(providerTaskID) > 512 {
		return ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin provider task id record: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var generation int64
	var currentID sql.NullString
	var unknown bool
	err = tx.QueryRow(ctx, `SELECT generation,current_operation_id::text,unknown_outcome
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID).
		Scan(&generation, &currentID, &unknown)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: lock VM for provider task id: %v", ErrUnavailable, err)
	}
	if generation != expectedGeneration || !unknown || !currentOperationIs(currentID, operationID) {
		return ErrConflict
	}
	var previous sql.NullString
	var providerKind string
	err = tx.QueryRow(ctx, `SELECT provider_task_id,provider_kind FROM runner_vm_operations
		WHERE id=$1 AND runner_vm_id=$2 AND status='unresolved' FOR UPDATE`, operationID, reservationID).Scan(&previous, &providerKind)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("%w: read current provider task id: %v", ErrUnavailable, err)
	}
	if providerKind != ProviderKindDirect {
		return fmt.Errorf("%w: provider task id is only valid for direct operations", ErrConflict)
	}
	if previous.Valid {
		if previous.String != providerTaskID {
			return fmt.Errorf("%w: provider task id changed for same operation", ErrConflict)
		}
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE runner_vm_operations SET provider_task_id=$2 WHERE id=$1 AND provider_task_id IS NULL`, operationID, providerTaskID)
	if err != nil {
		return fmt.Errorf("%w: record provider task id: %v", ErrUnavailable, err)
	}
	// The audit key upid_recorded is the historical name; new events use the
	// provider-neutral one.
	if err := appendAudit(ctx, tx, actor, "runner_vm.operation.provider_task_id_recorded", "runner_vm", reservationID,
		"unresolved", "", "", "", map[string]any{"operation_id": operationID, "provider_task_id": providerTaskID}); err != nil {
		return fmt.Errorf("%w: audit provider task id: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit provider task id: %v", ErrUnavailable, err)
	}
	return nil
}

func validateVMResolution(now time.Time, op RunnerVMOperation, proof RunnerVMResolution) error {
	if proof.Outcome != "succeeded" && proof.Outcome != "failed" ||
		!ValidID(proof.EvidenceID) || !proof.PostStateVerified ||
		proof.ObservedAt.IsZero() || proof.ObservedAt.After(now.Add(time.Second)) ||
		now.Sub(proof.ObservedAt) > 30*time.Second {
		return ErrDenied
	}
	switch proof.Source {
	// Historical rows carry the persisted value "upid"; proofs in flight
	// since 0030 use the provider-neutral name.
	case "provider_task_id":
		if op.ProviderKind != ProviderKindDirect || op.ProviderTaskID == "" {
			return ErrDenied
		}
	case "clone_marker":
		if op.ProviderKind != ProviderKindDirect || op.Kind != "clone" {
			return ErrDenied
		}
	case "operator":
		// An operator vouches for the outcome, not for a Terraform state
		// snapshot, so the approval must not arrive carrying a digest that
		// would read as a reconciliation nobody performed.
		if !ValidID(proof.OperatorApprovalID) || proof.ReconciliationSHA256 != "" {
			return ErrDenied
		}
	case "terraform_state":
		if op.ProviderKind != ProviderKindTerraform || op.TerraformApplyStartedAt == nil || proof.PlanSHA256 != op.PlanSHA256 ||
			proof.StateIdentitySHA256 != op.StateIdentitySHA256 ||
			!runnerVMHexSHA256.MatchString(proof.ReconciliationSHA256) {
			return ErrDenied
		}
		if !validTerraformObservedState(op.Kind, proof.Outcome, proof.TerraformStateHasVM,
			proof.TerraformVMAbsent, proof.TerraformVMStatus) {
			return ErrDenied
		}
	case "terraform_preflight":
		if proof.Outcome != "failed" || (op.ProviderKind != ProviderKindDirect && op.ProviderKind != ProviderKindTerraform) ||
			op.ProviderTaskID != "" || op.TerraformApplyStartedAt != nil || proof.ReconciliationSHA256 != "" {
			return ErrDenied
		}
		if op.ProviderKind == ProviderKindDirect && (op.PlanSHA256 != "" || proof.PlanSHA256 != "" || proof.StateIdentitySHA256 != "") {
			return ErrDenied
		}
		if op.ProviderKind == ProviderKindTerraform && (op.PlanSHA256 == "" || proof.PlanSHA256 != op.PlanSHA256 || proof.StateIdentitySHA256 != op.StateIdentitySHA256) {
			return ErrDenied
		}
	default:
		return ErrDenied
	}
	return nil
}

// validTerraformObservedState requires the runtime's parsed Terraform state and
// independent provider observation to agree with both the operation and outcome.
func validTerraformObservedState(kind, outcome string, stateHasVM, vmAbsent bool, vmStatus string) bool {
	switch kind {
	case "clone":
		return outcome == "succeeded" && stateHasVM && !vmAbsent && vmStatus == "stopped" ||
			outcome == "failed" && !stateHasVM && vmAbsent && vmStatus == ""
	case "start":
		return outcome == "succeeded" && stateHasVM && !vmAbsent && vmStatus == "running" ||
			outcome == "failed" && stateHasVM && !vmAbsent && vmStatus == "stopped"
	case "stop":
		return outcome == "succeeded" && stateHasVM && !vmAbsent && vmStatus == "stopped" ||
			outcome == "failed" && stateHasVM && !vmAbsent && vmStatus == "running"
	case "destroy":
		return outcome == "succeeded" && !stateHasVM && vmAbsent && vmStatus == "" ||
			outcome == "failed" && stateHasVM && !vmAbsent && vmStatus == "stopped"
	default:
		return false
	}
}

// lockTerraformReconciliationState binds proof to the state snapshot persisted
// by the authenticated Terraform backend and prevents concurrent state writes
// or lock acquisition until the resolution transaction commits.
func lockTerraformReconciliationState(ctx context.Context, tx pgx.Tx, reservationID, proofSHA string) error {
	var stateSHA sql.NullString
	var locked bool
	err := tx.QueryRow(ctx, `SELECT state_sha256,lock_id IS NOT NULL
		FROM runner_vm_terraform_states WHERE runner_vm_id=$1 FOR UPDATE`, reservationID).
		Scan(&stateSHA, &locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return fmt.Errorf("%w: lock Terraform reconciliation snapshot: %v", ErrUnavailable, err)
	}
	if locked {
		return ErrDenied
	}
	expected := sha256.Sum256([]byte("ra8ci-no-state"))
	if stateSHA.Valid {
		if !runnerVMHexSHA256.MatchString(stateSHA.String) || proofSHA != stateSHA.String {
			return ErrDenied
		}
		return nil
	}
	if proofSHA != hex.EncodeToString(expected[:]) {
		return ErrDenied
	}
	return nil
}

func VMOperationSuccessState(kind string) string {
	switch kind {
	case "clone", "stop":
		return "stopped"
	case "start":
		return "running"
	case "destroy":
		return "released"
	default:
		return ""
	}
}

// ResolveRunnerVMOperation closes an unknown outcome only with fresh,
// independently observed post-state evidence. A failed mutation must mean a
// verified no-effect; otherwise the operation remains unresolved.
func (s *Store) ResolveRunnerVMOperation(ctx context.Context, actor, reservationID string, expectedGeneration int64, operationID string, proof RunnerVMResolution) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 ||
		!ValidID(reservationID) || !ValidID(operationID) || expectedGeneration < 1 {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin VM reconciliation: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock VM reconciliation: %v", ErrUnavailable, err)
	}
	if vm.Generation != expectedGeneration || !vm.UnknownOutcome || vm.CurrentOperationID != operationID {
		return RunnerVM{}, ErrConflict
	}
	op, err := getRunnerVMOperation(ctx, tx, operationID)
	if err != nil {
		return RunnerVM{}, err
	}
	if op.RunnerVMID != reservationID || op.Status != "unresolved" || op.Generation != vm.Generation || op.PendingState != vm.State {
		return RunnerVM{}, ErrConflict
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: reconciliation clock: %v", ErrUnavailable, err)
	}
	if err := validateVMResolution(now, op, proof); err != nil {
		return RunnerVM{}, err
	}
	if proof.Source == "terraform_state" {
		if err := lockTerraformReconciliationState(ctx, tx, reservationID, proof.ReconciliationSHA256); err != nil {
			return RunnerVM{}, err
		}
	}
	nextState := op.FromState
	if proof.Outcome == "succeeded" {
		nextState = VMOperationSuccessState(op.Kind)
		if op.Kind == "start" && vm.CleanupRequested {
			nextState = "draining"
		}
	}
	if nextState == "" {
		return RunnerVM{}, ErrConflict
	}
	nextCreationOpID := vm.CreationOperationID
	if op.Kind == "clone" && proof.Outcome == "failed" {
		nextCreationOpID, err = NewID()
		if err != nil {
			return RunnerVM{}, fmt.Errorf("%w: next creation operation ID: %v", ErrUnavailable, err)
		}
	}
	_, err = tx.Exec(ctx, `UPDATE runner_vm_operations SET status=$2,resolved_at=clock_timestamp(),
		resolution_evidence_id=$3,resolution_source=$4,resolution_observed_at=$5,
		resolution_approval_id=$6,reconciliation_sha256=$7 WHERE id=$1 AND status='unresolved'`,
		op.ID, proof.Outcome, proof.EvidenceID, proof.Source, proof.ObservedAt,
		nullable(proof.OperatorApprovalID), nullable(proof.ReconciliationSHA256))
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: close VM operation: %v", ErrUnavailable, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET state=$3,generation=generation+1,
		creation_operation_id=$5,unknown_outcome=false,current_operation_id=NULL,updated_at=clock_timestamp(),
		ended_at=CASE WHEN $3='released' THEN clock_timestamp() ELSE NULL END,
		estimated_cost_usd=CASE WHEN $3='released' THEN
			GREATEST(0::double precision, EXTRACT(EPOCH FROM (clock_timestamp() - created_at))) * hourly_cost_usd / 3600.0
			ELSE estimated_cost_usd END
		WHERE id=$1 AND generation=$2 AND current_operation_id=$4 AND unknown_outcome=true`,
		reservationID, vm.Generation, nextState, operationID, nextCreationOpID)
	if err != nil || tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: VM reconciliation CAS: %v", ErrConflict, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm."+op.Kind+"."+proof.Outcome,
		"runner_vm", reservationID, proof.Outcome, vm.State, nextState, "",
		map[string]any{"operation_id": operationID, "generation": vm.Generation + 1,
			"evidence_id": proof.EvidenceID, "source": proof.Source,
			"reconciliation_sha256":  proof.ReconciliationSHA256,
			"terraform_state_has_vm": proof.TerraformStateHasVM,
			"terraform_vm_absent":    proof.TerraformVMAbsent,
			"terraform_vm_status":    proof.TerraformVMStatus}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit VM reconciliation: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit VM reconciliation: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, reservationID)
}

func (s *Store) transitionRunnerVM(ctx context.Context, actor, id string, expectedGeneration int64, from []string, to, action string, runnerID int64, runnerName string) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(id) || expectedGeneration < 1 {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin VM transition: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock VM transition: %v", ErrUnavailable, err)
	}
	allowed := false
	for _, state := range from {
		allowed = allowed || vm.State == state
	}
	if !allowed || vm.UnknownOutcome || vm.Generation != expectedGeneration {
		return RunnerVM{}, ErrConflict
	}
	var runnerIDValue any
	var runnerNameValue any
	if runnerID > 0 {
		if (vm.ExternalRunnerName != "" && vm.ExternalRunnerName != runnerName) ||
			(vm.ExternalRunnerID > 0 && vm.ExternalRunnerID != runnerID) {
			return RunnerVM{}, ErrConflict
		}
		runnerIDValue, runnerNameValue = runnerID, runnerName
	} else {
		runnerIDValue = nullablePositive(vm.ExternalRunnerID)
		runnerNameValue = nullable(vm.ExternalRunnerName)
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET state=$3,generation=generation+1,
		external_runner_id=$4,external_runner_name=$5,
		cleanup_requested=cleanup_requested OR $6,updated_at=clock_timestamp()
		WHERE id=$1 AND generation=$2 AND unknown_outcome=false`,
		id, vm.Generation, to, runnerIDValue, runnerNameValue, to == "draining")
	if err != nil || tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: VM transition CAS: %v", ErrConflict, err)
	}
	if err := appendAudit(ctx, tx, actor, action, "runner_vm", id, "ok",
		vm.State, to, "", map[string]any{"generation": vm.Generation + 1,
			"external_runner_id": runnerID}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit VM transition: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit VM transition: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, id)
}

// RecordRunnerVMRegistrationIntent records the exact runner name before JIT
// minting without claiming the guest. The reaper can look up this name when
// GitHub has not sent a job-started event with the external ID.
func (s *Store) RecordRunnerVMRegistrationIntent(ctx context.Context, actor, reservationID string,
	expectedGeneration int64, runnerName string) error {
	return s.recordRunnerVMRegistration(ctx, actor, reservationID, expectedGeneration, runnerName, 0)
}

// RecordRunnerVMMintedRegistration binds the ID confirmed by GitHub without
// claiming the guest. The actual job-started event still owns the claim.
func (s *Store) RecordRunnerVMMintedRegistration(ctx context.Context, actor, reservationID string,
	expectedGeneration int64, runnerName string, runnerID int64) error {
	if runnerID <= 0 {
		return ErrInvalid
	}
	return s.recordRunnerVMRegistration(ctx, actor, reservationID, expectedGeneration, runnerName, runnerID)
}

func (s *Store) recordRunnerVMRegistration(ctx context.Context, actor, reservationID string,
	expectedGeneration int64, runnerName string, runnerID int64) error {
	if s == nil || s.pool == nil || ctx == nil || actor == "" || len(actor) > 256 ||
		!ValidID(reservationID) || expectedGeneration < 1 || !scaleset.ValidVMName(runnerName) {
		return ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin runner registration intent: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var existing string
	var existingID int64
	err = tx.QueryRow(ctx, `SELECT COALESCE(external_runner_name,''),COALESCE(external_runner_id,0) FROM runner_vms
		WHERE id=$1 AND generation=$2 AND state='running'
		AND NOT unknown_outcome AND NOT cleanup_requested AND claimed_at IS NULL
		AND ($3::bigint > 0 OR unclaimed_deadline > clock_timestamp())
		FOR UPDATE`, reservationID, expectedGeneration, runnerID).Scan(&existing, &existingID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("%w: lock runner registration intent: %v", ErrUnavailable, err)
	}
	if (existing != "" && existing != runnerName) ||
		(runnerID > 0 && (existing != runnerName || (existingID > 0 && existingID != runnerID))) {
		return ErrConflict
	}
	if existing == runnerName && (runnerID == 0 || existingID == runnerID) {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE runner_vms SET external_runner_name=$2,
		external_runner_id=COALESCE($3,external_runner_id),updated_at=clock_timestamp()
		WHERE id=$1`, reservationID, runnerName, nullablePositive(runnerID))
	if err != nil {
		return fmt.Errorf("%w: record runner registration: %v", ErrUnavailable, err)
	}
	action := "runner_vm.registration_intended"
	if runnerID > 0 {
		action = "runner_vm.registration_minted"
	}
	if err := appendAudit(ctx, tx, actor, action, "runner_vm", reservationID,
		"ok", "running", "running", "", map[string]any{"runner_name": runnerName, "runner_id": runnerID}); err != nil {
		return fmt.Errorf("%w: audit runner registration: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit runner registration intent: %v", ErrUnavailable, err)
	}
	return nil
}

// MarkRunnerVMRegistered binds the external runner ID after the exact VM is
// running. The runner identity is not accepted during initial reservation.
func (s *Store) MarkRunnerVMRegistered(ctx context.Context, actor, reservationID string, expectedGeneration, externalRunnerID int64, externalRunnerName string) (RunnerVM, error) {
	if externalRunnerID <= 0 || len(externalRunnerName) == 0 || len(externalRunnerName) > 256 {
		return RunnerVM{}, ErrInvalid
	}
	return s.transitionRunnerVM(ctx, actor, reservationID, expectedGeneration,
		[]string{"running"}, "registered", "runner_vm.registered", externalRunnerID, externalRunnerName)
}

// MarkRunnerVMDraining forbids another start/registration while the scaler
// obtains fresh drained/no-active-job evidence for stop.
func (s *Store) MarkRunnerVMDraining(ctx context.Context, actor, reservationID string, expectedGeneration int64) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) || expectedGeneration < 1 {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin VM drain: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock VM drain: %v", ErrUnavailable, err)
	}
	if vm.CleanupRequested {
		return vm, nil
	}
	if vm.Generation != expectedGeneration {
		return RunnerVM{}, ErrConflict
	}
	nextState := vm.State
	if !vm.UnknownOutcome {
		switch vm.State {
		case "reserved", "stopped":
			// Job ended before clone/start. Keep the safe state for abandon/destroy.
		case "running", "registered":
			nextState = "draining"
		default:
			return RunnerVM{}, ErrConflict
		}
	}
	nextGeneration := vm.Generation
	if !vm.UnknownOutcome {
		nextGeneration++
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET state=$3,cleanup_requested=true,
		generation=generation+CASE WHEN unknown_outcome THEN 0 ELSE 1 END,
		updated_at=clock_timestamp()
		WHERE id=$1 AND generation=$2 AND cleanup_requested=false`,
		vm.ID, vm.Generation, nextState)
	if err != nil || tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: drain fence CAS: %v", ErrConflict, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.draining", "runner_vm", vm.ID,
		"ok", vm.State, nextState, "", map[string]any{"generation": nextGeneration,
			"pending_operation": vm.UnknownOutcome}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit VM drain: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit VM drain: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, vm.ID)
}

// MarkRunnerVMClaimed records that a job actually took this runner, which
// ends the reaper's interest in it for good. It is deliberately not a
// generation-fenced transition: claiming is not a provider mutation, and
// bumping the generation here would invalidate an in-flight operation CAS
// that has nothing to do with the job starting.
//
// Idempotent by design. The forge redelivers, and the second delivery must
// not move the claim timestamp, so the write is fenced on claimed_at IS NULL
// and a row already claimed is returned unchanged.
// ExpireUnclaimedRunnerVM shortens an unclaimed reservation's deadline so
// the unclaimed reaper revokes its registration and destroys the guest on its
// next pass instead of waiting out the full lease after cancellation.
func (s *Store) ExpireUnclaimedRunnerVM(ctx context.Context, actor, reservationID string) (RunnerVM, bool, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) {
		return RunnerVM{}, false, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: begin unclaimed expire: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+`
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, false, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: lock unclaimed expire: %v", ErrUnavailable, err)
	}
	if !UnclaimedReservation(vm) {
		return vm, false, nil
	}
	var newDeadline time.Time
	err = tx.QueryRow(ctx, `UPDATE runner_vms
		SET unclaimed_deadline = LEAST(unclaimed_deadline, created_at + interval '1 microsecond'),
			updated_at = clock_timestamp()
		WHERE id=$1 AND claimed_at IS NULL AND state <> 'released'
		RETURNING unclaimed_deadline`, vm.ID).Scan(&newDeadline)
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: expire unclaimed deadline: %v", ErrConflict, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.unclaimed_expired", "runner_vm", vm.ID,
		"ok", vm.State, vm.State, "", map[string]any{
			"previous_unclaimed_deadline": vm.UnclaimedDeadline.UTC().Format(time.RFC3339Nano),
			"unclaimed_deadline":          newDeadline.UTC().Format(time.RFC3339Nano),
		}); err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: audit unclaimed expire: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: commit unclaimed expire: %v", ErrUnavailable, err)
	}
	updated, err := s.GetRunnerVM(ctx, vm.ID)
	if err != nil {
		return RunnerVM{}, false, err
	}
	return updated, true, nil
}

func (s *Store) MarkRunnerVMClaimed(ctx context.Context, actor, reservationID string) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin claim: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+`
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock claim: %v", ErrUnavailable, err)
	}
	if vm.ClaimedAt != nil {
		return vm, nil
	}
	if vm.State == "released" {
		return RunnerVM{}, fmt.Errorf("%w: reservation already released", ErrConflict)
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET claimed_at=clock_timestamp(),
		updated_at=clock_timestamp() WHERE id=$1 AND claimed_at IS NULL`, vm.ID)
	if err != nil || tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: claim CAS: %v", ErrConflict, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.claimed", "runner_vm", vm.ID,
		"ok", vm.State, vm.State, "", map[string]any{
			"unclaimed_deadline": vm.UnclaimedDeadline.UTC().Format(time.RFC3339Nano)}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit claim: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit claim: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, vm.ID)
}

// ListExpiredUnclaimedRunnerVMs is the unclaimed-runner reaper's work queue:
// reservations whose deadline has passed with no job ever taking them,
// soonest deadline first. The WHERE clause is built from unclaimedCandidate,
// the same predicate UnclaimedExpired states in Go, so the queue and the
// guard a caller re-runs under its own lock cannot drift apart.
func (s *Store) ListExpiredUnclaimedRunnerVMs(ctx context.Context, scaleSetID int64, now time.Time, limit int) ([]RunnerVM, error) {
	return s.listExpiredUnclaimedRunnerVMs(ctx, "", scaleSetID, now, limit)
}

// ListExpiredUnclaimedRunnerVMsForRepo scopes the unclaimed-runner reaper's
// work queue by repository + scale_set_id.
func (s *Store) ListExpiredUnclaimedRunnerVMsForRepo(ctx context.Context, repository string, scaleSetID int64, now time.Time, limit int) ([]RunnerVM, error) {
	if repository == "" || len(repository) > 512 {
		return nil, ErrInvalid
	}
	return s.listExpiredUnclaimedRunnerVMs(ctx, repository, scaleSetID, now, limit)
}

func (s *Store) listExpiredUnclaimedRunnerVMs(ctx context.Context, repository string, scaleSetID int64, now time.Time, limit int) ([]RunnerVM, error) {
	if s == nil || s.pool == nil || scaleSetID <= 0 || now.IsZero() || limit < 1 || limit > 1000 {
		return nil, ErrInvalid
	}
	var (
		rows pgx.Rows
		err  error
	)
	if repository == "" {
		query := `SELECT ` + runnerVMColumns + ` FROM runner_vms
			WHERE scale_set_id=$1 AND ` + fmt.Sprintf(unclaimedCandidate, 2) + `
			ORDER BY unclaimed_deadline,id LIMIT $3`
		rows, err = s.pool.Query(ctx, query, scaleSetID, now.UTC(), limit)
	} else {
		query := `SELECT ` + runnerVMColumns + ` FROM runner_vms
			WHERE repository=$1 AND scale_set_id=$2 AND ` + fmt.Sprintf(unclaimedCandidate, 3) + `
			ORDER BY unclaimed_deadline,id LIMIT $4`
		rows, err = s.pool.Query(ctx, query, repository, scaleSetID, now.UTC(), limit)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: list expired unclaimed VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	return scanRunnerVMs(rows, "expired unclaimed VM")
}

// ListUnresolvedRunnerVMs is the restart queue. Every row needs explicit
// provider reconciliation before a new mutation can be issued.
func (s *Store) ListUnresolvedRunnerVMs(ctx context.Context, scaleSetID int64, limit int) ([]RunnerVM, error) {
	return s.listUnresolvedRunnerVMs(ctx, "", scaleSetID, limit)
}

// ListUnresolvedRunnerVMsForRepo scopes the unresolved restart queue by
// repository + scale_set_id.
func (s *Store) ListUnresolvedRunnerVMsForRepo(ctx context.Context, repository string, scaleSetID int64, limit int) ([]RunnerVM, error) {
	if repository == "" || len(repository) > 512 {
		return nil, ErrInvalid
	}
	return s.listUnresolvedRunnerVMs(ctx, repository, scaleSetID, limit)
}

func (s *Store) listUnresolvedRunnerVMs(ctx context.Context, repository string, scaleSetID int64, limit int) ([]RunnerVM, error) {
	if s == nil || s.pool == nil || scaleSetID <= 0 || limit < 1 || limit > 1000 {
		return nil, ErrInvalid
	}
	var (
		rows pgx.Rows
		err  error
	)
	if repository == "" {
		rows, err = s.pool.Query(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms
			WHERE scale_set_id=$1 AND unknown_outcome=true ORDER BY updated_at,id LIMIT $2`, scaleSetID, limit)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms
			WHERE repository=$1 AND scale_set_id=$2 AND unknown_outcome=true ORDER BY updated_at,id LIMIT $3`, repository, scaleSetID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: list unresolved VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	return scanRunnerVMs(rows, "unresolved VM")
}

func scanRunnerVMs(rows pgx.Rows, label string) ([]RunnerVM, error) {
	var result []RunnerVM
	for rows.Next() {
		vm, err := scanRunnerVM(rows)
		if err != nil {
			return nil, fmt.Errorf("%w: %s scan: %v", ErrUnavailable, label, err)
		}
		result = append(result, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: %s rows: %v", ErrUnavailable, label, err)
	}
	return result, nil
}
