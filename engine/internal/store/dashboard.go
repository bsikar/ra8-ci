// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/jackc/pgx/v5"
)

// DashboardVM is a read-only projection of a runner_vms row for the fleet UI.
type DashboardVM struct {
	ID                 string     `json:"id"`
	Provider           string     `json:"provider"`
	InstanceID         string     `json:"instance_id"`
	VMName             string     `json:"vm_name"`
	Repository         string     `json:"repository"`
	ScaleSetID         int64      `json:"scale_set_id"`
	State              string     `json:"state"`
	Location           string     `json:"location"`
	Scope              string     `json:"scope"`
	JobID              string     `json:"job_id"`
	WorkflowRunID      int64      `json:"workflow_run_id"`
	WorkflowAttempt    int        `json:"workflow_attempt"`
	WorkflowRef        string     `json:"workflow_ref"`
	CommitSHA          string     `json:"commit_sha"`
	ExternalRunnerName string     `json:"external_runner_name,omitempty"`
	UnknownOutcome     bool       `json:"unknown_outcome"`
	CleanupRequested   bool       `json:"cleanup_requested"`
	Claimed            bool       `json:"claimed"`
	ClaimedAt          *time.Time `json:"claimed_at,omitempty"`
	UnclaimedDeadline  time.Time  `json:"unclaimed_deadline"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	EndedAt            *time.Time `json:"ended_at,omitempty"`
	HourlyCostUSD      float64    `json:"hourly_cost_usd,omitempty"`
	EstimatedCostUSD   float64    `json:"estimated_cost_usd,omitempty"`
}

// DashboardProviderStat holds dynamic per-provider aggregates computed from
// runner_vms without hardcoding any provider names.
type DashboardProviderStat struct {
	Provider       string  `json:"provider"`
	ActiveTotal    int     `json:"active_total"`
	Running        int     `json:"running"`
	Provisioning   int     `json:"provisioning"`
	Registered     int     `json:"registered"`
	Stopping       int     `json:"stopping"`
	UnknownOutcome int     `json:"unknown_outcome"`
	Completed24h   int     `json:"completed_24h"`
	Spend24hUSD    float64 `json:"spend_24h_usd"`
	Spend30dUSD    float64 `json:"spend_30d_usd"`
}

const dashboardVMColumns = `id::text, provider, instance_id, vm_name, repository, scale_set_id,
	state, location, scope, job_id, workflow_run_id, workflow_attempt, workflow_ref,
	commit_sha, COALESCE(external_runner_name, ''), unknown_outcome, cleanup_requested,
	claimed_at, unclaimed_deadline, created_at, updated_at, ended_at,
	hourly_cost_usd, estimated_cost_usd`

func scanDashboardVM(rows pgx.Rows) (DashboardVM, error) {
	var vm DashboardVM
	var claimedAt, endedAt *time.Time
	if err := rows.Scan(
		&vm.ID, &vm.Provider, &vm.InstanceID, &vm.VMName, &vm.Repository, &vm.ScaleSetID,
		&vm.State, &vm.Location, &vm.Scope, &vm.JobID, &vm.WorkflowRunID, &vm.WorkflowAttempt,
		&vm.WorkflowRef, &vm.CommitSHA, &vm.ExternalRunnerName, &vm.UnknownOutcome,
		&vm.CleanupRequested, &claimedAt, &vm.UnclaimedDeadline, &vm.CreatedAt,
		&vm.UpdatedAt, &endedAt, &vm.HourlyCostUSD, &vm.EstimatedCostUSD,
	); err != nil {
		return DashboardVM{}, err
	}
	vm.ClaimedAt = claimedAt
	vm.Claimed = claimedAt != nil
	vm.EndedAt = endedAt
	return vm, nil
}

func normalizeDashboardRepositories(repositories []string) []string {
	if len(repositories) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(repositories))
	out := make([]string, 0, len(repositories))
	for _, r := range repositories {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

// AuthorizeAnyRepositoryRead verifies that a verified client certificate holds
// PermissionRead on at least one repository under ClientAPIGrantAllowed.
func (s *Store) AuthorizeAnyRepositoryRead(ctx context.Context, certDER []byte) (string, error) {
	principal, _, err := s.AuthorizeDashboardReadRepositories(ctx, certDER)
	return principal, err
}

// AuthorizeDashboardReadRepositories verifies a client certificate and returns
// its principal ID along with all repositories granted PermissionRead under
// ClientAPIGrantAllowed. A "*" entry denotes fleet-wide dashboard access.
func (s *Store) AuthorizeDashboardReadRepositories(ctx context.Context, certDER []byte) (string, []string, error) {
	if s == nil || s.pool == nil || ctx == nil || len(certDER) == 0 {
		return "", nil, ErrDenied
	}
	sum := sha256.Sum256(certDER)
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT p.principal_id, p.kind, g.role, g.repository
		FROM api_principals p
		JOIN api_grants g ON g.principal_id = p.principal_id
		WHERE p.cert_sha256 = $1 AND p.revoked_at IS NULL AND p.expires_at > clock_timestamp()
		AND p.kind = ANY($2) AND g.role = ANY($3)
		ORDER BY g.repository ASC`, hex.EncodeToString(sum[:]),
		principalKindsForPermission(PermissionRead), grantRolesForPermission(PermissionRead))
	if err != nil {
		return "", nil, fmt.Errorf("%w: authorize dashboard certificate: %v", ErrUnavailable, err)
	}
	defer rows.Close()

	var principal string
	seen := make(map[string]struct{})
	repos := make([]string, 0, 4)
	for rows.Next() {
		var pID, kind, role, repo string
		if scanErr := rows.Scan(&pID, &kind, &role, &repo); scanErr != nil {
			return "", nil, fmt.Errorf("%w: scan dashboard grant: %v", ErrUnavailable, scanErr)
		}
		if !clientAPIGrantAllowed(kind, role, PermissionRead) {
			continue
		}
		repo = strings.TrimSpace(repo)
		if repo == "" {
			continue
		}
		if principal == "" {
			principal = pID
		}
		if _, dup := seen[repo]; !dup {
			seen[repo] = struct{}{}
			repos = append(repos, repo)
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, fmt.Errorf("%w: iterate dashboard grants: %v", ErrUnavailable, err)
	}
	if principal == "" || len(repos) == 0 {
		return "", nil, ErrDenied
	}
	return principal, repos, nil
}

// ListDashboardActiveVMs returns all active (non-released) runner VMs across
// every provider and repository, newest first.
func (s *Store) ListDashboardActiveVMs(ctx context.Context) ([]DashboardVM, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	rows, err := s.pool.Query(ctx, `SELECT `+dashboardVMColumns+`
		FROM runner_vms
		WHERE state <> 'released'
		ORDER BY created_at DESC
		LIMIT 500`)
	if err != nil {
		return nil, fmt.Errorf("%w: list active dashboard VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	out := make([]DashboardVM, 0, 32)
	for rows.Next() {
		vm, scanErr := scanDashboardVM(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("%w: scan active dashboard VM: %v", ErrUnavailable, scanErr)
		}
		out = append(out, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate active dashboard VMs: %v", ErrUnavailable, err)
	}
	return out, nil
}

// ListDashboardActiveVMsForRepositories returns active runner VMs scoped to
// the specified authorized repositories, newest first.
func (s *Store) ListDashboardActiveVMsForRepositories(ctx context.Context, repositories []string) ([]DashboardVM, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	repos := normalizeDashboardRepositories(repositories)
	if len(repos) == 0 {
		return []DashboardVM{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+dashboardVMColumns+`
		FROM runner_vms
		WHERE state <> 'released' AND repository = ANY($1)
		ORDER BY created_at DESC
		LIMIT 500`, repos)
	if err != nil {
		return nil, fmt.Errorf("%w: list scoped active dashboard VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	out := make([]DashboardVM, 0, 32)
	for rows.Next() {
		vm, scanErr := scanDashboardVM(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("%w: scan scoped active dashboard VM: %v", ErrUnavailable, scanErr)
		}
		out = append(out, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate scoped active dashboard VMs: %v", ErrUnavailable, err)
	}
	return out, nil
}

// ListDashboardRecentCompletedVMs returns the most recently released runner
// VMs across every provider and repository.
func (s *Store) ListDashboardRecentCompletedVMs(ctx context.Context, limit int) ([]DashboardVM, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	if limit <= 0 {
		limit = 40
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `SELECT `+dashboardVMColumns+`
		FROM runner_vms
		WHERE state = 'released'
		ORDER BY ended_at DESC NULLS LAST, updated_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: list recent completed dashboard VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	out := make([]DashboardVM, 0, limit)
	for rows.Next() {
		vm, scanErr := scanDashboardVM(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("%w: scan completed dashboard VM: %v", ErrUnavailable, scanErr)
		}
		out = append(out, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate completed dashboard VMs: %v", ErrUnavailable, err)
	}
	return out, nil
}

// ListDashboardRecentCompletedVMsForRepositories returns recently released
// runner VMs scoped to the specified authorized repositories.
func (s *Store) ListDashboardRecentCompletedVMsForRepositories(ctx context.Context, limit int, repositories []string) ([]DashboardVM, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	repos := normalizeDashboardRepositories(repositories)
	if len(repos) == 0 {
		return []DashboardVM{}, nil
	}
	if limit <= 0 {
		limit = 40
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `SELECT `+dashboardVMColumns+`
		FROM runner_vms
		WHERE state = 'released' AND repository = ANY($2)
		ORDER BY ended_at DESC NULLS LAST, updated_at DESC
		LIMIT $1`, limit, repos)
	if err != nil {
		return nil, fmt.Errorf("%w: list scoped recent completed dashboard VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	out := make([]DashboardVM, 0, limit)
	for rows.Next() {
		vm, scanErr := scanDashboardVM(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("%w: scan scoped completed dashboard VM: %v", ErrUnavailable, scanErr)
		}
		out = append(out, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate scoped completed dashboard VMs: %v", ErrUnavailable, err)
	}
	return out, nil
}

// ListDashboardProviderStats returns dynamic per-provider counts and rolling
// 24h/30d spend across every provider observed in runner_vms.
func (s *Store) ListDashboardProviderStats(ctx context.Context) ([]DashboardProviderStat, error) {
	return s.listDashboardProviderStats(ctx, nil, false)
}

// ListDashboardProviderStatsForRepositories returns per-provider counts and
// rolling 24h/30d spend scoped exclusively to the authorized repositories.
func (s *Store) ListDashboardProviderStatsForRepositories(ctx context.Context, repositories []string) ([]DashboardProviderStat, error) {
	return s.listDashboardProviderStats(ctx, repositories, true)
}

func (s *Store) listDashboardProviderStats(ctx context.Context, repositories []string, scoped bool) ([]DashboardProviderStat, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	var repos []string
	if scoped {
		repos = normalizeDashboardRepositories(repositories)
		if len(repos) == 0 {
			return []DashboardProviderStat{}, nil
		}
	}
	var now time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, fmt.Errorf("%w: dashboard clock: %v", ErrUnavailable, err)
	}
	now = now.UTC()
	dayStart := now.Add(-cloudSpendWindowDay)
	monthStart := now.Add(-cloudSpendWindowMonth)
	staleBefore := now.Add(-5 * time.Minute)

	query := `SELECT
		provider,
		COUNT(*) FILTER (WHERE state <> 'released'),
		COUNT(*) FILTER (WHERE state = 'running'),
		COUNT(*) FILTER (WHERE state IN ('reserved', 'cloning', 'stopped', 'starting')),
		COUNT(*) FILTER (WHERE state = 'registered'),
		COUNT(*) FILTER (WHERE state IN ('draining', 'stopping', 'deleting')),
		COUNT(*) FILTER (WHERE state <> 'released' AND unknown_outcome AND (state NOT IN ('cloning', 'starting', 'stopping', 'deleting') OR updated_at < $4)),
		COUNT(*) FILTER (WHERE state = 'released' AND ended_at >= $2),
		COALESCE(SUM(
			CASE WHEN hourly_cost_usd > 0 AND COALESCE(ended_at, $1) > $2 AND created_at < $1 THEN
				GREATEST(0::double precision,
					EXTRACT(EPOCH FROM (LEAST(COALESCE(ended_at, $1), $1) - GREATEST(created_at, $2))))
					* hourly_cost_usd / 3600.0
			ELSE 0::double precision END
		), 0::double precision),
		COALESCE(SUM(
			CASE WHEN hourly_cost_usd > 0 AND COALESCE(ended_at, $1) > $3 AND created_at < $1 THEN
				GREATEST(0::double precision,
					EXTRACT(EPOCH FROM (LEAST(COALESCE(ended_at, $1), $1) - GREATEST(created_at, $3))))
					* hourly_cost_usd / 3600.0
			ELSE 0::double precision END
		), 0::double precision)
		FROM runner_vms
		WHERE (state <> 'released' OR ended_at >= $3)`
	args := []any{now, dayStart, monthStart, staleBefore}
	if scoped {
		query += ` AND repository = ANY($5)`
		args = append(args, repos)
	}
	query += ` GROUP BY provider ORDER BY provider`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("%w: list dashboard provider stats: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	out := make([]DashboardProviderStat, 0, 8)
	for rows.Next() {
		var st DashboardProviderStat
		if err := rows.Scan(
			&st.Provider, &st.ActiveTotal, &st.Running, &st.Provisioning,
			&st.Registered, &st.Stopping, &st.UnknownOutcome, &st.Completed24h,
			&st.Spend24hUSD, &st.Spend30dUSD,
		); err != nil {
			return nil, fmt.Errorf("%w: scan dashboard provider stats: %v", ErrUnavailable, err)
		}
		st.Spend24hUSD = roundUSD6(st.Spend24hUSD)
		st.Spend30dUSD = roundUSD6(st.Spend30dUSD)
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate dashboard provider stats: %v", ErrUnavailable, err)
	}
	return out, nil
}

// ListDashboardBoards returns all persisted HIL board snapshots ordered by board ID.
func (s *Store) ListDashboardBoards(ctx context.Context) ([]board.Snapshot, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	rows, err := s.pool.Query(ctx, `SELECT board_id, version, state FROM board_snapshots ORDER BY board_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("%w: list dashboard boards: %v", ErrUnavailable, err)
	}
	defer rows.Close()

	var boards []board.Snapshot
	for rows.Next() {
		var boardID string
		var version int64
		var raw []byte
		if err := rows.Scan(&boardID, &version, &raw); err != nil {
			return nil, fmt.Errorf("%w: scan dashboard board: %v", ErrUnavailable, err)
		}
		var snap board.Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil || snap.BoardID != boardID || snap.Version != uint64(version) {
			return nil, fmt.Errorf("%w: dashboard board snapshot %q is corrupt", ErrUnavailable, boardID)
		}
		if err := board.Validate(snap); err != nil {
			return nil, fmt.Errorf("%w: dashboard board snapshot %q is invalid: %v", ErrUnavailable, boardID, err)
		}
		boards = append(boards, snap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate dashboard boards: %v", ErrUnavailable, err)
	}
	return boards, nil
}
