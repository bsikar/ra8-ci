package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

var runnerVMNode = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var runnerVMTerraformVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var runnerVMHexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RunnerVMInput identifies one GitHub job attempt and an exact, pre-approved
// provider target/template. It contains no runner token or API credential.
type RunnerVMInput struct {
	ScaleSetID      int64
	JobID           string
	RunnerRequestID int64
	WorkflowRunID   int64
	WorkflowAttempt int
	Repository      string
	WorkflowRef     string
	EventName       string
	CommitSHA       string
	Provider        string
	InstanceID      string
	Location        string
	Scope           string
	Storage         string
	Name            string
	TemplateID      string
	TemplateName    string
	TemplateDigest  string
}

type RunnerVM struct {
	ID string
	RunnerVMInput
	CreationOperationID string
	State               string
	Generation          int64
	UnknownOutcome      bool
	CleanupRequested    bool
	CurrentOperationID  string
	ExternalRunnerID    int64
	ExternalRunnerName  string
	UnclaimedDeadline   time.Time
	ClaimedAt           *time.Time
	HourlyCostUSD       float64
	EstimatedCostUSD    float64
	CreatedAt           time.Time
	UpdatedAt           time.Time
	EndedAt             *time.Time
}

// RunnerVMOperation is a committed intent. PriorRequestIssued is false only
// for the process that created that intent; a replay must reconcile before
// asking the provider to mutate anything.
type RunnerVMOperation struct {
	ID                      string
	RunnerVMID              string
	Kind                    string
	FromState               string
	PendingState            string
	Generation              int64
	Status                  string
	ProviderTaskID          string
	ProviderKind            string
	TerraformVersion        string
	PlanSHA256              string
	ModuleSHA256            string
	InputSHA256             string
	ProviderLockSHA256      string
	ReconciliationSHA256    string
	StateIdentitySHA256     string
	TerraformApplyStartedAt *time.Time
	PriorRequestIssued      bool
}

type RunnerVMSafetyEvidence struct {
	EvidenceID           string
	ObservedAt           time.Time
	Drained              bool
	NoActiveJob          bool
	RunnerDeregistered   bool
	ExpectedConfigDigest string
	ApprovalID           string
	ExternalRunnerID     int64
}

type RunnerVMTerraformPlanEvidence struct {
	TerraformVersion    string
	PlanSHA256          string
	ModuleSHA256        string
	InputSHA256         string
	ProviderLockSHA256  string
	StateIdentitySHA256 string
	PreparedAt          time.Time
}

// RunnerVMBootstrapEvidence contains only validated, non-secret guest readiness
// and JIT identity metadata. The encoded JIT configuration is never accepted.
type RunnerVMBootstrapEvidence struct {
	ReservationID       string
	InstanceID          string
	CommitSHA           string
	GuestOS             string
	GuestArchitecture   string
	ServiceAccount      string
	RunnerBinarySHA256  string
	AgentBinarySHA256   string
	ReadinessSHA256     string
	JITConfigSHA256     string
	JITConfigExpiresAt  time.Time
	EvidenceID          string
	StartedAt           time.Time
	CompletedAt         time.Time
	PreparedAt          time.Time
	PostBootIdleTimeout time.Duration
}

// RecordRunnerVMBootstrapEvidence durably audits validated readiness and JIT
// metadata against the exact, still-running reservation. It intentionally
// stores only digests and never receives the JIT credential bytes.
const maxBootstrapDuration = 15 * time.Minute

func validRunnerVMBootstrapEvidence(evidence RunnerVMBootstrapEvidence, now time.Time) bool {
	return ValidID(evidence.ReservationID) && scaleset.ValidInstanceID(evidence.InstanceID) &&
		commitSHA.MatchString(evidence.CommitSHA) &&
		(evidence.GuestOS == "linux" || evidence.GuestOS == "windows") &&
		(evidence.GuestArchitecture == "amd64" || evidence.GuestArchitecture == "arm64") &&
		scaleset.ValidUserName(evidence.ServiceAccount) &&
		runnerVMHexSHA256.MatchString(evidence.RunnerBinarySHA256) &&
		runnerVMHexSHA256.MatchString(evidence.AgentBinarySHA256) &&
		runnerVMHexSHA256.MatchString(evidence.ReadinessSHA256) &&
		runnerVMHexSHA256.MatchString(evidence.JITConfigSHA256) &&
		ValidID(evidence.EvidenceID) && !evidence.StartedAt.IsZero() && !evidence.CompletedAt.IsZero() && !evidence.PreparedAt.IsZero() &&
		!evidence.StartedAt.After(evidence.CompletedAt) && evidence.CompletedAt.Sub(evidence.StartedAt) <= maxBootstrapDuration &&
		!evidence.CompletedAt.After(now.Add(time.Second)) && now.Sub(evidence.CompletedAt) <= 5*time.Minute &&
		!evidence.PreparedAt.After(now.Add(time.Second)) && now.Sub(evidence.PreparedAt) <= 5*time.Minute &&
		evidence.JITConfigExpiresAt.After(now) &&
		!evidence.JITConfigExpiresAt.After(now.Add(time.Hour)) &&
		(evidence.PostBootIdleTimeout == 0 || ValidPostBootIdleTimeout(evidence.PostBootIdleTimeout))
}

func (s *Store) RecordRunnerVMBootstrapEvidence(ctx context.Context, actor string, evidence RunnerVMBootstrapEvidence) error {
	now := time.Now()
	if s == nil || s.pool == nil || ctx == nil || actor == "" || len(actor) > 256 ||
		!validRunnerVMBootstrapEvidence(evidence, now) {
		return ErrInvalid
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("%w: begin runner bootstrap audit: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var instanceID, commitSHAValue, state string
	var cleanupRequested, unknownOutcome bool
	var claimedAt sql.NullTime
	var unclaimedDeadline time.Time
	err = tx.QueryRow(ctx, `SELECT instance_id,commit_sha,state,cleanup_requested,unknown_outcome,claimed_at,unclaimed_deadline
		FROM runner_vms WHERE id=$1 FOR UPDATE`, evidence.ReservationID).Scan(
		&instanceID, &commitSHAValue, &state, &cleanupRequested, &unknownOutcome, &claimedAt, &unclaimedDeadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: read runner bootstrap reservation: %v", ErrUnavailable, err)
	}
	if instanceID != evidence.InstanceID || commitSHAValue != evidence.CommitSHA || state != "running" || cleanupRequested || unknownOutcome {
		return fmt.Errorf("%w: bootstrap evidence does not match a running reservation", ErrConflict)
	}
	if !claimedAt.Valid && evidence.PostBootIdleTimeout > 0 {
		if err := tx.QueryRow(ctx, `UPDATE runner_vms
			SET unclaimed_deadline = LEAST(unclaimed_deadline, clock_timestamp() + $2::bigint * interval '1 microsecond'),
				updated_at = clock_timestamp()
			WHERE id=$1 AND claimed_at IS NULL AND state='running' AND NOT cleanup_requested AND NOT unknown_outcome
			RETURNING unclaimed_deadline`,
			evidence.ReservationID, evidence.PostBootIdleTimeout.Microseconds()).Scan(&unclaimedDeadline); err != nil {
			return fmt.Errorf("%w: tighten post-boot unclaimed deadline: %v", ErrUnavailable, err)
		}
	}
	auditMeta := map[string]any{
		"evidence_id": evidence.EvidenceID, "instance_id": evidence.InstanceID,
		"commit_sha": evidence.CommitSHA, "guest_os": evidence.GuestOS,
		"guest_architecture": evidence.GuestArchitecture, "service_account": evidence.ServiceAccount,
		"runner_binary_sha256":   evidence.RunnerBinarySHA256,
		"agent_binary_sha256":    evidence.AgentBinarySHA256,
		"readiness_sha256":       evidence.ReadinessSHA256,
		"jit_config_sha256":      evidence.JITConfigSHA256,
		"jit_config_expires_at":  evidence.JITConfigExpiresAt.UTC(),
		"bootstrap_started_at":   evidence.StartedAt.UTC(),
		"bootstrap_completed_at": evidence.CompletedAt.UTC(),
		"bootstrap_duration_ms":  evidence.CompletedAt.Sub(evidence.StartedAt).Milliseconds(),
		"prepared_at":            evidence.PreparedAt.UTC(),
		"unclaimed_deadline":     unclaimedDeadline.UTC().Format(time.RFC3339Nano),
	}
	if evidence.PostBootIdleTimeout > 0 {
		auditMeta["post_boot_idle_timeout_ms"] = evidence.PostBootIdleTimeout.Milliseconds()
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.bootstrap.ready", "runner_vm", evidence.ReservationID,
		"ok", "running", "ready", "", auditMeta); err != nil {
		return fmt.Errorf("%w: append runner bootstrap evidence: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit runner bootstrap evidence: %v", ErrUnavailable, err)
	}
	return nil
}

// RunnerVMResolution must be produced after independent provider observation
// (provider task/config evidence or Terraform state reconciliation). A boolean
// claim without source-specific evidence cannot close an unknown operation.
type RunnerVMResolution struct {
	Outcome              string // succeeded or failed (verified no effect)
	EvidenceID           string
	Source               string // provider_task_id (historically "upid"), clone_marker, operator, terraform_state, or terraform_preflight
	ObservedAt           time.Time
	PostStateVerified    bool
	OperatorApprovalID   string
	PlanSHA256           string
	StateIdentitySHA256  string
	ReconciliationSHA256 string
	TerraformStateHasVM  bool
	TerraformVMAbsent    bool
	TerraformVMStatus    string
}

func nullablePositive(value int64) any {
	if value <= 0 {
		return nil
	}
	return value
}

const runnerVMColumns = `id::text,scale_set_id,job_id,runner_request_id,workflow_run_id,
	workflow_attempt,repository,workflow_ref,event_name,commit_sha,provider,instance_id,location,scope,storage,vm_name,
	template_id,template_name,template_digest,creation_operation_id::text,state,generation,
	unknown_outcome,cleanup_requested,current_operation_id::text,external_runner_id,external_runner_name,
	unclaimed_deadline,claimed_at,hourly_cost_usd,estimated_cost_usd,created_at,updated_at,ended_at`

func scanRunnerVM(row pgx.Row) (RunnerVM, error) {
	var vm RunnerVM
	var operation, runnerName, templateDigest sql.NullString
	var runnerID sql.NullInt64
	var ended, claimed sql.NullTime
	err := row.Scan(&vm.ID, &vm.ScaleSetID, &vm.JobID, &vm.RunnerRequestID,
		&vm.WorkflowRunID, &vm.WorkflowAttempt, &vm.Repository, &vm.WorkflowRef, &vm.EventName,
		&vm.CommitSHA, &vm.Provider, &vm.InstanceID, &vm.Location, &vm.Scope, &vm.Storage, &vm.Name,
		&vm.TemplateID, &vm.TemplateName, &templateDigest, &vm.CreationOperationID, &vm.State,
		&vm.Generation, &vm.UnknownOutcome, &vm.CleanupRequested, &operation, &runnerID, &runnerName,
		&vm.UnclaimedDeadline, &claimed, &vm.HourlyCostUSD, &vm.EstimatedCostUSD, &vm.CreatedAt, &vm.UpdatedAt, &ended)
	vm.TemplateDigest = templateDigest.String
	vm.CurrentOperationID, vm.ExternalRunnerID, vm.ExternalRunnerName = operation.String, runnerID.Int64, runnerName.String
	if claimed.Valid {
		vm.ClaimedAt = &claimed.Time
	}
	if ended.Valid {
		vm.EndedAt = &ended.Time
	}
	return vm, err
}

// SameRunnerVMInput reports whether candidate matches an existing immutable VM
// reservation. Pre-migration rows with an empty EventName match any candidate
// EventName so rolling upgrades do not reject replayed job deliveries.
func SameRunnerVMInput(existing, candidate RunnerVMInput) bool {
	if existing.EventName == "" {
		candidate.EventName = ""
	}
	return existing == candidate
}

func validRunnerVMInput(in RunnerVMInput) bool {
	return in.ScaleSetID > 0 && len(in.JobID) > 0 && len(in.JobID) <= 128 &&
		in.RunnerRequestID >= 0 && in.WorkflowRunID > 0 && in.WorkflowAttempt > 0 &&
		len(in.Repository) > 0 && len(in.Repository) <= 512 &&
		len(in.WorkflowRef) > 0 && len(in.WorkflowRef) <= 1024 &&
		len(in.EventName) <= 64 &&
		commitSHA.MatchString(in.CommitSHA) && scaleset.ValidProviderName(in.Provider) &&
		scaleset.ValidInstanceID(in.InstanceID) &&
		scaleset.ValidInstanceID(in.TemplateID) && in.TemplateID != in.InstanceID &&
		len(in.Location) > 0 && len(in.Location) <= 128 && len(in.Scope) > 0 && len(in.Scope) <= 128 &&
		len(in.Storage) > 0 && len(in.Storage) <= 128 && scaleset.ValidVMName(in.Name) &&
		scaleset.ValidVMName(in.TemplateName) && commitSHA.MatchString(in.TemplateDigest)
}

const (
	reserveRunnerVMExistingActiveSQL = `SELECT ` + runnerVMColumns + ` FROM runner_vms
		WHERE repository=$1 AND scale_set_id=$2 AND job_id=$3 AND state <> 'released'`
	getRunnerVMByJobSQL = `SELECT ` + runnerVMColumns + `
		FROM runner_vms
		WHERE scale_set_id=$1 AND job_id=$2
		ORDER BY (state <> 'released') DESC, created_at DESC, id DESC
		LIMIT 1`
	getRunnerVMByRepoJobSQL = `SELECT ` + runnerVMColumns + `
		FROM runner_vms
		WHERE repository=$1 AND scale_set_id=$2 AND job_id=$3
		ORDER BY (state <> 'released') DESC, created_at DESC, id DESC
		LIMIT 1`
	getActiveRunnerVMByRepoJobSQL = `SELECT ` + runnerVMColumns + `
		FROM runner_vms
		WHERE repository=$1 AND scale_set_id=$2 AND job_id=$3 AND state <> 'released'
		ORDER BY created_at DESC, id DESC
		LIMIT 1`
	getRunnerVMByExternalRunnerSQL = `SELECT ` + runnerVMColumns + `
		FROM runner_vms
		WHERE scale_set_id=$1 AND external_runner_id=$2 AND external_runner_name=$3
		ORDER BY (state <> 'released') DESC, created_at DESC, id DESC
		LIMIT 1`
	getRunnerVMByRepoExternalRunnerSQL = `SELECT ` + runnerVMColumns + `
		FROM runner_vms
		WHERE repository=$1 AND scale_set_id=$2 AND external_runner_id=$3 AND external_runner_name=$4
		ORDER BY (state <> 'released') DESC, created_at DESC, id DESC
		LIMIT 1`
)

// ReserveRunnerVM inserts a job-attempt reservation unique among active
// (state <> 'released') rows. Repeating the exact key and identity while an
// active reservation exists returns the original markers; changed identity or
// an active instance collision fails without changing any existing reservation.
// Once a prior reservation has been released, historical released rows remain
// for audit while a fresh reservation (e.g., on an overflow tier) can be created.
//
// The unclaimed deadline is part of the reservation, not a later decoration:
// a single-use credential is minted against this row, and the deadline is
// what says when an unused one stops being live. A replay returns the
// original row with its original deadline, so a repeated delivery can never
// extend the life of a reservation nobody ever claimed.
func (s *Store) ReserveRunnerVM(ctx context.Context, actor string, in RunnerVMInput, unclaimedLease time.Duration) (RunnerVM, bool, error) {
	return s.reserveRunnerVM(ctx, actor, in, unclaimedLease, CloudGuardrailOptions{})
}

func (s *Store) reserveRunnerVM(ctx context.Context, actor string, in RunnerVMInput, unclaimedLease time.Duration, guard CloudGuardrailOptions) (RunnerVM, bool, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !validRunnerVMInput(in) || !guard.Valid() {
		return RunnerVM{}, false, ErrInvalid
	}
	if !ValidUnclaimedLease(unclaimedLease) {
		return RunnerVM{}, false, fmt.Errorf("%w: unclaimed lease %s outside [%s,%s]",
			ErrInvalid, unclaimedLease, minUnclaimedLease, maxUnclaimedLease)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: begin VM reservation: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	key := fmt.Sprintf("runner-vm:%s:%d:%s", in.Repository, in.ScaleSetID, in.JobID)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 9))", key); err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: VM reservation lock: %v", ErrUnavailable, err)
	}
	existing, err := scanRunnerVM(tx.QueryRow(ctx, reserveRunnerVMExistingActiveSQL, in.Repository, in.ScaleSetID, in.JobID))
	if err == nil {
		if !SameRunnerVMInput(existing.RunnerVMInput, in) {
			return RunnerVM{}, false, fmt.Errorf("%w: job attempt reservation changed", ErrConflict)
		}
		return existing, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, false, fmt.Errorf("%w: reservation lookup: %v", ErrUnavailable, err)
	}
	if guard.HasCloudCaps() && IsCloudProvider(in.Provider) {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, $2))", cloudGuardLockKey, cloudGuardLockSeed); err != nil {
			return RunnerVM{}, false, fmt.Errorf("%w: cloud guardrail lock: %v", ErrUnavailable, err)
		}
		summary, err := queryCloudSpendSummary(ctx, tx, time.Time{})
		if err != nil {
			return RunnerVM{}, false, err
		}
		if guard.MaxCloudVMs > 0 && summary.ActiveCloudVMs >= guard.MaxCloudVMs {
			return RunnerVM{}, false, fmt.Errorf("%w: active_cloud_vms=%d max_cloud_vms=%d",
				ErrCapacityReached, summary.ActiveCloudVMs, guard.MaxCloudVMs)
		}
		if guard.DailySpendCapUSD > 0 && summary.Spend24hUSD >= guard.DailySpendCapUSD {
			return RunnerVM{}, false, fmt.Errorf("%w: spend_24h_usd=%.4f daily_spend_cap_usd=%.2f",
				ErrCloudSpendCapReached, summary.Spend24hUSD, guard.DailySpendCapUSD)
		}
		if guard.MonthlySpendCapUSD > 0 && summary.Spend30dUSD >= guard.MonthlySpendCapUSD {
			return RunnerVM{}, false, fmt.Errorf("%w: spend_30d_usd=%.4f monthly_spend_cap_usd=%.2f",
				ErrCloudSpendCapReached, summary.Spend30dUSD, guard.MonthlySpendCapUSD)
		}
	}
	effectiveMaxActive := s.maxActiveRunnerVMsLimit()
	if guard.MaxConcurrentVMs > 0 && (effectiveMaxActive == 0 || guard.MaxConcurrentVMs < effectiveMaxActive) {
		effectiveMaxActive = guard.MaxConcurrentVMs
	}
	if effectiveMaxActive > 0 {
		capKey := fmt.Sprintf("runner-vm-cap:%s:%s", in.Provider, in.Location)
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 10))", capKey); err != nil {
			return RunnerVM{}, false, fmt.Errorf("%w: VM capacity lock: %v", ErrUnavailable, err)
		}
		var active int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM runner_vms WHERE provider=$1 AND location=$2 AND state <> 'released'`,
			in.Provider, in.Location).Scan(&active); err != nil {
			return RunnerVM{}, false, fmt.Errorf("%w: count active runner VMs: %v", ErrUnavailable, err)
		}
		if active >= effectiveMaxActive {
			return RunnerVM{}, false, fmt.Errorf("%w: provider %s/%s active VMs (%d) reached max_concurrent_vms (%d)",
				ErrCapacityReached, in.Provider, in.Location, active, effectiveMaxActive)
		}
	}
	if guard.MaxRepoConcurrentVMs > 0 && in.Repository != "" {
		repoCapKey := fmt.Sprintf("runner-vm-repo-cap:%s:%d:%s", in.Repository, in.ScaleSetID, in.Provider)
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 12))", repoCapKey); err != nil {
			return RunnerVM{}, false, fmt.Errorf("%w: repo VM capacity lock: %v", ErrUnavailable, err)
		}
		var repoActive int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM runner_vms WHERE repository=$1 AND scale_set_id=$2 AND provider=$3 AND state <> 'released'`,
			in.Repository, in.ScaleSetID, in.Provider).Scan(&repoActive); err != nil {
			return RunnerVM{}, false, fmt.Errorf("%w: count active repo runner VMs: %v", ErrUnavailable, err)
		}
		if repoActive >= guard.MaxRepoConcurrentVMs {
			return RunnerVM{}, false, fmt.Errorf("%w: repository %s provider %s active VMs (%d) reached max_per_repo_vms (%d)",
				ErrCapacityReached, in.Repository, in.Provider, repoActive, guard.MaxRepoConcurrentVMs)
		}
	}
	id, err := NewID()
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: reservation ID: %v", ErrUnavailable, err)
	}
	creationID, err := NewID()
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: creation operation ID: %v", ErrUnavailable, err)
	}
	hourlyCost := 0.0
	if IsCloudProvider(in.Provider) {
		hourlyCost = guard.HourlyCostUSD
	}
	var unclaimedDeadline time.Time
	err = tx.QueryRow(ctx, `INSERT INTO runner_vms
		(id,scale_set_id,job_id,runner_request_id,workflow_run_id,workflow_attempt,
		repository,workflow_ref,event_name,commit_sha,provider,instance_id,location,scope,storage,vm_name,
		template_id,template_name,template_digest,creation_operation_id,state,hourly_cost_usd,created_at,unclaimed_deadline)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,'reserved',$21,
			statement_timestamp(), statement_timestamp() + $22::bigint * interval '1 microsecond')
		RETURNING unclaimed_deadline`,
		id, in.ScaleSetID, in.JobID, in.RunnerRequestID, in.WorkflowRunID,
		in.WorkflowAttempt, in.Repository, in.WorkflowRef, in.EventName, in.CommitSHA, in.Provider, in.InstanceID,
		in.Location, in.Scope, in.Storage, in.Name, in.TemplateID, in.TemplateName, in.TemplateDigest,
		creationID, hourlyCost, unclaimedLease.Microseconds()).Scan(&unclaimedDeadline)
	if err != nil {
		return RunnerVM{}, false, classifyMutationError(err, "reserve exact VM")
	}
	auditReason := map[string]any{"scale_set_id": in.ScaleSetID,
		"job_id": in.JobID, "workflow_attempt": in.WorkflowAttempt,
		"provider": in.Provider, "location": in.Location, "instance_id": in.InstanceID,
		"creation_operation_id": creationID,
		"unclaimed_deadline":    unclaimedDeadline.UTC().Format(time.RFC3339Nano)}
	if hourlyCost > 0 {
		auditReason["hourly_cost_usd"] = hourlyCost
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.reserved", "runner_vm", id,
		"ok", "", "reserved", "", auditReason); err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: audit VM reservation: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: commit VM reservation: %v", ErrUnavailable, err)
	}
	vm, err := s.GetRunnerVM(ctx, id)
	return vm, true, err
}

func (s *Store) GetRunnerVM(ctx context.Context, reservationID string) (RunnerVM, error) {
	if s == nil || s.pool == nil || !ValidID(reservationID) {
		return RunnerVM{}, ErrInvalid
	}
	vm, err := scanRunnerVM(s.pool.QueryRow(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms WHERE id=$1`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: read runner VM: %v", ErrUnavailable, err)
	}
	return vm, nil
}

// ListActiveRunnerInstances returns the durable reservations that still hold
// an instance ID on one provider location. Released rows do not hold the slot;
// every other state, including an unresolved operation, does.
func (s *Store) ListActiveRunnerInstances(ctx context.Context, provider, location string) ([]string, error) {
	if s == nil || s.pool == nil || ctx == nil || !scaleset.ValidProviderName(provider) || !runnerVMNode.MatchString(location) {
		return nil, ErrInvalid
	}
	rows, err := s.pool.Query(ctx, `SELECT instance_id FROM runner_vms WHERE provider=$1 AND location=$2 AND state <> 'released' ORDER BY instance_id`, provider, location)
	if err != nil {
		return nil, fmt.Errorf("%w: list active runner instances: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("%w: read active runner instance: %v", ErrUnavailable, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: finish active runner instance listing: %v", ErrUnavailable, err)
	}
	return ids, nil
}

// CountActiveRunnerVMs counts durable reservations on one provider/location
// whose state is not 'released'.
func (s *Store) CountActiveRunnerVMs(ctx context.Context, provider, location string) (int, error) {
	if s == nil || s.pool == nil || ctx == nil || !scaleset.ValidProviderName(provider) || !runnerVMNode.MatchString(location) {
		return 0, ErrInvalid
	}
	var active int
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM runner_vms WHERE provider=$1 AND location=$2 AND state <> 'released'`,
		provider, location).Scan(&active); err != nil {
		return 0, fmt.Errorf("%w: count active runner VMs: %v", ErrUnavailable, err)
	}
	return active, nil
}

// CountActiveRunnerVMsForInstances counts durable reservations on one
// provider/location whose instance_id belongs to instanceIDs and whose state
// is not 'released'. This scopes overflow slot accounting to a tier's allowed
// instance pool (for example Proxmox allowed_vmids) so unrelated scale sets on
// the same host do not starve each other.
func (s *Store) CountActiveRunnerVMsForInstances(ctx context.Context, provider, location string, instanceIDs []string) (int, error) {
	if s == nil || s.pool == nil || ctx == nil || !scaleset.ValidProviderName(provider) || !runnerVMNode.MatchString(location) {
		return 0, ErrInvalid
	}
	if len(instanceIDs) == 0 {
		return 0, nil
	}
	for _, id := range instanceIDs {
		if !scaleset.ValidInstanceID(id) {
			return 0, ErrInvalid
		}
	}
	var active int
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM runner_vms WHERE provider=$1 AND location=$2 AND instance_id = ANY($3) AND state <> 'released'`,
		provider, location, instanceIDs).Scan(&active); err != nil {
		return 0, fmt.Errorf("%w: count active runner VMs for instances: %v", ErrUnavailable, err)
	}
	return active, nil
}

// CountActiveRunnerVMsForScaleSet counts durable reservations for one scale set
// whose state is not 'released'.
func (s *Store) CountActiveRunnerVMsForScaleSet(ctx context.Context, scaleSetID int64) (int, error) {
	return s.countActiveRunnerVMsForScaleSet(ctx, "", scaleSetID)
}

// CountActiveRunnerVMsForRepoScaleSet counts durable reservations for one
// repository + scale set whose state is not 'released'.
func (s *Store) CountActiveRunnerVMsForRepoScaleSet(ctx context.Context, repository string, scaleSetID int64) (int, error) {
	if repository == "" || len(repository) > 512 {
		return 0, ErrInvalid
	}
	return s.countActiveRunnerVMsForScaleSet(ctx, repository, scaleSetID)
}

// CountActiveRunnerVMsForRepoScaleSetProvider counts durable reservations for
// one repository, scale set, and provider whose state is not 'released'.
func (s *Store) CountActiveRunnerVMsForRepoScaleSetProvider(ctx context.Context, repository string, scaleSetID int64, provider string) (int, error) {
	if s == nil || s.pool == nil || ctx == nil || repository == "" || len(repository) > 512 ||
		scaleSetID <= 0 || !scaleset.ValidProviderName(provider) {
		return 0, ErrInvalid
	}
	var active int
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM runner_vms WHERE repository=$1 AND scale_set_id=$2 AND provider=$3 AND state <> 'released'`,
		repository, scaleSetID, provider).Scan(&active); err != nil {
		return 0, fmt.Errorf("%w: count active runner VMs for repo scale set provider: %v", ErrUnavailable, err)
	}
	return active, nil
}

// ListActiveUnclaimedWorkflowRefs returns distinct non-empty workflow_ref
// values of non-released, unclaimed runner reservations on a scale set (scoping
// to repository when non-empty). Callers use this to avoid launching
// conflicting HIL privilege domains concurrently on a shared scale set.
func (s *Store) ListActiveUnclaimedWorkflowRefs(ctx context.Context, repository string, scaleSetID int64) ([]string, error) {
	if s == nil || s.pool == nil || ctx == nil || scaleSetID <= 0 || len(repository) > 512 {
		return nil, ErrInvalid
	}
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT workflow_ref FROM runner_vms
		WHERE scale_set_id=$1
		  AND ($2='' OR repository=$2)
		  AND state <> 'released'
		  AND claimed_at IS NULL
		  AND workflow_ref <> ''`,
		scaleSetID, repository)
	if err != nil {
		return nil, fmt.Errorf("%w: list active unclaimed workflow refs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	var refs []string
	for rows.Next() {
		var ref string
		if err := rows.Scan(&ref); err != nil {
			return nil, fmt.Errorf("%w: scan active unclaimed workflow ref: %v", ErrUnavailable, err)
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate active unclaimed workflow refs: %v", ErrUnavailable, err)
	}
	return refs, nil
}

// ListActiveUnclaimedRunnerVMs returns non-released, unclaimed runner
// reservations with a non-empty workflow_ref on a scale set (scoping to
// repository when non-empty), ordered oldest first. Callers use this to
// enforce HIL branch isolation while bounding stale/ghost rows by claim
// deadline and surfacing diagnostic metadata (vmid, unknown_outcome, age).
func (s *Store) ListActiveUnclaimedRunnerVMs(ctx context.Context, repository string, scaleSetID int64) ([]RunnerVM, error) {
	if s == nil || s.pool == nil || ctx == nil || scaleSetID <= 0 || len(repository) > 512 {
		return nil, ErrInvalid
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+runnerVMColumns+` FROM runner_vms
		WHERE scale_set_id=$1
		  AND ($2='' OR repository=$2)
		  AND state <> 'released'
		  AND claimed_at IS NULL
		  AND workflow_ref <> ''
		ORDER BY created_at ASC, id ASC`,
		scaleSetID, repository)
	if err != nil {
		return nil, fmt.Errorf("%w: list active unclaimed runner VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	var vms []RunnerVM
	for rows.Next() {
		vm, scanErr := scanRunnerVM(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("%w: scan active unclaimed runner VM: %v", ErrUnavailable, scanErr)
		}
		vms = append(vms, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate active unclaimed runner VMs: %v", ErrUnavailable, err)
	}
	return vms, nil
}

func (s *Store) countActiveRunnerVMsForScaleSet(ctx context.Context, repository string, scaleSetID int64) (int, error) {
	if s == nil || s.pool == nil || ctx == nil || scaleSetID <= 0 {
		return 0, ErrInvalid
	}
	var active int
	var err error
	if repository == "" {
		err = s.pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM runner_vms WHERE scale_set_id=$1 AND state <> 'released'`,
			scaleSetID).Scan(&active)
	} else {
		err = s.pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM runner_vms WHERE repository=$1 AND scale_set_id=$2 AND state <> 'released'`,
			repository, scaleSetID).Scan(&active)
	}
	if err != nil {
		return 0, fmt.Errorf("%w: count active runner VMs for scale set: %v", ErrUnavailable, err)
	}
	return active, nil
}

// ReservationRunID derives a deterministic 16-hex identifier from a reservation ID
// so concurrent jobs from the same workflow run do not collide on per-run lab
// networking resources.
func ReservationRunID(reservationID string) string {
	sum := sha256.Sum256([]byte("runner-vm-run:" + reservationID))
	return hex.EncodeToString(sum[:8])
}

// GetRunnerVMByJob must be called before choosing a VMID on inbox replay.
// Active (state <> 'released') reservations take precedence over historical
// released rows, with the newest released row returned when no active row exists.
func (s *Store) GetRunnerVMByJob(ctx context.Context, scaleSetID int64, jobID string) (RunnerVM, error) {
	return s.getRunnerVMByJob(ctx, "", scaleSetID, jobID)
}

// GetRunnerVMByRepoJob looks up a VM reservation scoped by repository +
// scale_set_id + job_id so colliding numeric scale-set IDs never cross-match.
// Active (state <> 'released') rows take precedence over historical released
// rows so audit history is preserved without shadowing an active retry.
func (s *Store) GetRunnerVMByRepoJob(ctx context.Context, repository string, scaleSetID int64, jobID string) (RunnerVM, error) {
	if repository == "" || len(repository) > 512 {
		return RunnerVM{}, ErrInvalid
	}
	return s.getRunnerVMByJob(ctx, repository, scaleSetID, jobID)
}

// GetActiveRunnerVMByRepoJob returns the active (state <> 'released') VM
// reservation scoped by repository + scale_set_id + job_id, ignoring historical
// released rows. Returns ErrNotFound when no unreleased reservation exists.
func (s *Store) GetActiveRunnerVMByRepoJob(ctx context.Context, repository string, scaleSetID int64, jobID string) (RunnerVM, error) {
	if s == nil || s.pool == nil || repository == "" || len(repository) > 512 || scaleSetID <= 0 || jobID == "" || len(jobID) > 128 {
		return RunnerVM{}, ErrInvalid
	}
	vm, err := scanRunnerVM(s.pool.QueryRow(ctx, getActiveRunnerVMByRepoJobSQL, repository, scaleSetID, jobID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: read active job VM reservation: %v", ErrUnavailable, err)
	}
	return vm, nil
}

func (s *Store) getRunnerVMByJob(ctx context.Context, repository string, scaleSetID int64, jobID string) (RunnerVM, error) {
	if s == nil || s.pool == nil || scaleSetID <= 0 || jobID == "" || len(jobID) > 128 {
		return RunnerVM{}, ErrInvalid
	}
	var row pgx.Row
	if repository == "" {
		row = s.pool.QueryRow(ctx, getRunnerVMByJobSQL, scaleSetID, jobID)
	} else {
		row = s.pool.QueryRow(ctx, getRunnerVMByRepoJobSQL, repository, scaleSetID, jobID)
	}
	vm, err := scanRunnerVM(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: read job VM reservation: %v", ErrUnavailable, err)
	}
	return vm, nil
}

// GetRunnerVMByExternalRunner looks up the latest VM reservation holding a
// minted or registered GitHub scale-set runner identity, preferring active
// (state <> 'released') reservations over historical released rows.
func (s *Store) GetRunnerVMByExternalRunner(ctx context.Context, scaleSetID, externalRunnerID int64, externalRunnerName string) (RunnerVM, error) {
	return s.getRunnerVMByExternalRunner(ctx, "", scaleSetID, externalRunnerID, externalRunnerName)
}

// GetRunnerVMByRepoExternalRunner scopes external runner lookup by
// repository + scale_set_id, preferring active (state <> 'released') rows.
func (s *Store) GetRunnerVMByRepoExternalRunner(ctx context.Context, repository string, scaleSetID, externalRunnerID int64, externalRunnerName string) (RunnerVM, error) {
	if repository == "" || len(repository) > 512 {
		return RunnerVM{}, ErrInvalid
	}
	return s.getRunnerVMByExternalRunner(ctx, repository, scaleSetID, externalRunnerID, externalRunnerName)
}

func (s *Store) getRunnerVMByExternalRunner(ctx context.Context, repository string, scaleSetID, externalRunnerID int64, externalRunnerName string) (RunnerVM, error) {
	if s == nil || s.pool == nil || scaleSetID <= 0 || externalRunnerID <= 0 || externalRunnerName == "" || len(externalRunnerName) > 128 {
		return RunnerVM{}, ErrInvalid
	}
	var row pgx.Row
	if repository == "" {
		row = s.pool.QueryRow(ctx, getRunnerVMByExternalRunnerSQL, scaleSetID, externalRunnerID, externalRunnerName)
	} else {
		row = s.pool.QueryRow(ctx, getRunnerVMByRepoExternalRunnerSQL, repository, scaleSetID, externalRunnerID, externalRunnerName)
	}
	vm, err := scanRunnerVM(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: read runner VM by external runner: %v", ErrUnavailable, err)
	}
	return vm, nil
}

func runnerVMOperationStates(kind, from string) (string, string, bool) {
	switch kind {
	case "clone":
		return "reserved", "cloning", from == "reserved"
	case "start":
		return "stopped", "starting", from == "stopped"
	case "stop":
		return "draining", "stopping", from == "draining"
	case "destroy":
		return "stopped", "deleting", from == "stopped"
	default:
		return "", "", false
	}
}

func validateVMSafety(now time.Time, kind string, proof RunnerVMSafetyEvidence) error {
	if kind != "stop" && kind != "destroy" {
		return nil
	}
	if !ValidID(proof.EvidenceID) || proof.ObservedAt.IsZero() ||
		proof.ObservedAt.After(now.Add(time.Second)) || now.Sub(proof.ObservedAt) > 10*time.Second ||
		!proof.Drained || !proof.NoActiveJob {
		return ErrDenied
	}
	if kind == "destroy" && (!proof.RunnerDeregistered || !ValidID(proof.ApprovalID) ||
		!commitSHA.MatchString(proof.ExpectedConfigDigest)) {
		return ErrDenied
	}
	return nil
}
