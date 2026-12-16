// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

// TelemetryCostQuery filters cloud cost-per-PR and 4-tier provider utilization queries.
type TelemetryCostQuery struct {
	Repository string
	Since      time.Time
	Limit      int
}

// PRCostSummary aggregates cloud spend and runner utilization for one PR.
type PRCostSummary struct {
	Repository      string             `json:"repository"`
	PRNumber        int                `json:"pr_number"`
	CommitSHA       string             `json:"commit_sha,omitempty"`
	VMRuns          int                `json:"vm_runs"`
	DurationSeconds int64              `json:"duration_seconds"`
	TotalCostUSD    float64            `json:"total_cost_usd"`
	ProviderCosts   map[string]float64 `json:"provider_costs"`
	LastRecordedAt  time.Time          `json:"last_recorded_at"`
}

// TierUtilizationStat summarizes utilization and spend for one infrastructure tier/provider.
type TierUtilizationStat struct {
	Tier            int     `json:"tier"`
	Provider        string  `json:"provider"`
	VMRuns          int     `json:"vm_runs"`
	ActiveVMs       int     `json:"active_vms"`
	DurationSeconds int64   `json:"duration_seconds"`
	UtilizationPct  float64 `json:"utilization_pct"`
	TotalCostUSD    float64 `json:"total_cost_usd"`
	PRCount         int     `json:"pr_count"`
}

// TelemetryCostsResult returns per-PR cloud spend and 4-tier provider utilization.
type TelemetryCostsResult struct {
	PRCosts         []PRCostSummary       `json:"pr_costs"`
	TierUtilization []TierUtilizationStat `json:"tier_utilization"`
	TotalCostUSD    float64               `json:"total_cost_usd"`
	AvgCostPerPRUSD float64               `json:"avg_cost_per_pr_usd"`
}

// QueryTelemetryCosts computes per-PR cloud cost and 4-tier provider utilization
// across pr_cost_telemetry, telemetry_provider_daily_rollups, and runner_vms.
func (s *Store) QueryTelemetryCosts(ctx context.Context, q TelemetryCostQuery) (TelemetryCostsResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return TelemetryCostsResult{}, ErrInvalid
	}
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	since := q.Since.UTC()
	if since.IsZero() {
		since = time.Now().UTC().Add(-30 * 24 * time.Hour)
	}

	prCosts, err := s.queryPRCostSummaries(ctx, q.Repository, since, limit)
	if err != nil {
		return TelemetryCostsResult{}, err
	}
	tiers, err := s.queryTierUtilization(ctx, q.Repository, since)
	if err != nil {
		return TelemetryCostsResult{}, err
	}

	var totalCost float64
	for _, pr := range prCosts {
		totalCost += pr.TotalCostUSD
	}
	avgCost := 0.0
	if len(prCosts) > 0 {
		avgCost = roundUSD6(totalCost / float64(len(prCosts)))
	}
	return TelemetryCostsResult{
		PRCosts:         prCosts,
		TierUtilization: tiers,
		TotalCostUSD:    roundUSD6(totalCost),
		AvgCostPerPRUSD: avgCost,
	}, nil
}

func (s *Store) queryPRCostSummaries(ctx context.Context, repository string, since time.Time, limit int) ([]PRCostSummary, error) {
	rows, err := s.pool.Query(ctx, `WITH combined AS (
		SELECT repository, pr_number, commit_sha, provider, vm_runs, duration_seconds, cost_usd, recorded_at
		FROM pr_cost_telemetry
		WHERE recorded_at >= $1 AND ($2 = '' OR repository = $2)
		UNION ALL
		SELECT repository,
			SUBSTRING(workflow_ref FROM '^refs/pull/([0-9]+)/')::integer AS pr_number,
			commit_sha, provider, 1 AS vm_runs,
			GREATEST(0, EXTRACT(EPOCH FROM (COALESCE(ended_at, clock_timestamp()) - created_at)))::bigint AS duration_seconds,
			CASE WHEN estimated_cost_usd > 0 THEN estimated_cost_usd
				ELSE GREATEST(0::double precision, EXTRACT(EPOCH FROM (COALESCE(ended_at, clock_timestamp()) - created_at))) * hourly_cost_usd / 3600.0
			END AS cost_usd,
			created_at AS recorded_at
		FROM runner_vms
		WHERE created_at >= $1
			AND ($2 = '' OR repository = $2)
			AND workflow_ref ~ '^refs/pull/[0-9]+/'
	)
	SELECT repository, pr_number, MAX(commit_sha), provider,
		COALESCE(SUM(vm_runs), 0)::integer,
		COALESCE(SUM(duration_seconds), 0)::bigint,
		COALESCE(SUM(cost_usd), 0)::double precision,
		MAX(recorded_at)
	FROM combined
	GROUP BY repository, pr_number, provider
	ORDER BY MAX(recorded_at) DESC
	LIMIT $3`,
		since, repository, limit*4)
	if err != nil {
		return nil, fmt.Errorf("%w: query pr cost summaries: %v", ErrUnavailable, err)
	}
	defer rows.Close()

	type prKey struct {
		repo string
		pr   int
	}
	byPR := make(map[prKey]*PRCostSummary)
	for rows.Next() {
		var repo, sha, provider string
		var prNum, vmRuns int
		var durSec int64
		var cost float64
		var recAt time.Time
		if err := rows.Scan(&repo, &prNum, &sha, &provider, &vmRuns, &durSec, &cost, &recAt); err != nil {
			return nil, fmt.Errorf("%w: scan pr cost summary: %v", ErrUnavailable, err)
		}
		k := prKey{repo, prNum}
		item, ok := byPR[k]
		if !ok {
			item = &PRCostSummary{
				Repository:    repo,
				PRNumber:      prNum,
				ProviderCosts: make(map[string]float64),
			}
			byPR[k] = item
		}
		if sha != "" && recAt.After(item.LastRecordedAt) {
			item.CommitSHA = sha
		}
		if recAt.After(item.LastRecordedAt) {
			item.LastRecordedAt = recAt
		}
		item.VMRuns += vmRuns
		item.DurationSeconds += durSec
		item.TotalCostUSD = roundUSD6(item.TotalCostUSD + cost)
		item.ProviderCosts[provider] = roundUSD6(item.ProviderCosts[provider] + cost)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate pr cost summaries: %v", ErrUnavailable, err)
	}

	out := make([]PRCostSummary, 0, len(byPR))
	for _, item := range byPR {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastRecordedAt.Equal(out[j].LastRecordedAt) {
			return out[i].LastRecordedAt.After(out[j].LastRecordedAt)
		}
		if out[i].Repository != out[j].Repository {
			return out[i].Repository < out[j].Repository
		}
		return out[i].PRNumber > out[j].PRNumber
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) queryTierUtilization(ctx context.Context, repository string, since time.Time) ([]TierUtilizationStat, error) {
	stats := map[string]*TierUtilizationStat{
		"azure":   {Tier: 1, Provider: "azure"},
		"gcp":     {Tier: 2, Provider: "gcp"},
		"proxmox": {Tier: 3, Provider: "proxmox"},
		"hyperv":  {Tier: 4, Provider: "hyperv"},
	}

	ensureProvider := func(provider string, tier int) *TierUtilizationStat {
		if st, ok := stats[provider]; ok {
			return st
		}
		if tier < 1 || tier > 4 {
			tier = telemetry.ProviderTier(provider)
		}
		st := &TierUtilizationStat{Tier: tier, Provider: provider}
		stats[provider] = st
		return st
	}

	if err := s.accumulatePRCostTiers(ctx, repository, since, ensureProvider); err != nil {
		return nil, err
	}
	if err := s.accumulateRunnerVMTiers(ctx, repository, since, ensureProvider); err != nil {
		return nil, err
	}
	if err := s.accumulateRollupTiers(ctx, repository, since, ensureProvider); err != nil {
		return nil, err
	}

	var totalRuns int
	for _, st := range stats {
		totalRuns += st.VMRuns
	}
	out := make([]TierUtilizationStat, 0, len(stats))
	for _, st := range stats {
		st.TotalCostUSD = roundUSD6(st.TotalCostUSD)
		if totalRuns > 0 {
			st.UtilizationPct = float64(int(float64(st.VMRuns)*10000.0/float64(totalRuns)+0.5)) / 100.0
		}
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tier != out[j].Tier {
			return out[i].Tier < out[j].Tier
		}
		return out[i].Provider < out[j].Provider
	})
	return out, nil
}

func (s *Store) accumulatePRCostTiers(ctx context.Context, repository string, since time.Time, ensure func(string, int) *TierUtilizationStat) error {
	rows, err := s.pool.Query(ctx, `SELECT provider, MIN(tier)::integer,
		COUNT(DISTINCT pr_number)::integer,
		COALESCE(SUM(vm_runs), 0)::integer,
		COALESCE(SUM(duration_seconds), 0)::bigint,
		COALESCE(SUM(cost_usd), 0)::double precision
		FROM pr_cost_telemetry
		WHERE recorded_at >= $1 AND ($2 = '' OR repository = $2)
		GROUP BY provider`, since, repository)
	if err != nil {
		return fmt.Errorf("%w: query pr cost tiers: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	for rows.Next() {
		var provider string
		var tier, prs, runs int
		var dur int64
		var cost float64
		if err := rows.Scan(&provider, &tier, &prs, &runs, &dur, &cost); err != nil {
			return fmt.Errorf("%w: scan pr cost tier: %v", ErrUnavailable, err)
		}
		st := ensure(provider, tier)
		st.PRCount += prs
		st.VMRuns += runs
		st.DurationSeconds += dur
		st.TotalCostUSD += cost
	}
	return rows.Err()
}

func (s *Store) accumulateRunnerVMTiers(ctx context.Context, repository string, since time.Time, ensure func(string, int) *TierUtilizationStat) error {
	rows, err := s.pool.Query(ctx, `SELECT provider,
		COUNT(*) FILTER (WHERE state <> 'released')::integer,
		COUNT(*)::integer,
		COALESCE(SUM(GREATEST(0, EXTRACT(EPOCH FROM (COALESCE(ended_at, clock_timestamp()) - created_at)))), 0)::bigint,
		COALESCE(SUM(CASE WHEN estimated_cost_usd > 0 THEN estimated_cost_usd
			ELSE GREATEST(0::double precision, EXTRACT(EPOCH FROM (COALESCE(ended_at, clock_timestamp()) - created_at))) * hourly_cost_usd / 3600.0
		END), 0)::double precision
		FROM runner_vms
		WHERE created_at >= $1 AND ($2 = '' OR repository = $2)
		GROUP BY provider`, since, repository)
	if err != nil {
		return fmt.Errorf("%w: query runner vm tiers: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	for rows.Next() {
		var provider string
		var active, runs int
		var dur int64
		var cost float64
		if err := rows.Scan(&provider, &active, &runs, &dur, &cost); err != nil {
			return fmt.Errorf("%w: scan runner vm tier: %v", ErrUnavailable, err)
		}
		st := ensure(provider, telemetry.ProviderTier(provider))
		st.ActiveVMs += active
		st.VMRuns += runs
		st.DurationSeconds += dur
		st.TotalCostUSD += cost
	}
	return rows.Err()
}

func (s *Store) accumulateRollupTiers(ctx context.Context, repository string, since time.Time, ensure func(string, int) *TierUtilizationStat) error {
	rows, err := s.pool.Query(ctx, `SELECT provider, MIN(tier)::integer,
		COALESCE(SUM(pr_count), 0)::integer,
		COALESCE(SUM(vm_runs), 0)::integer,
		COALESCE(SUM(total_duration_seconds), 0)::bigint,
		COALESCE(SUM(total_cost_usd), 0)::double precision
		FROM telemetry_provider_daily_rollups
		WHERE bucket_date >= ($1 AT TIME ZONE 'UTC')::date AND ($2 = '' OR repository = $2)
		GROUP BY provider`, since, repository)
	if err != nil {
		return fmt.Errorf("%w: query rollup tiers: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	for rows.Next() {
		var provider string
		var tier, prs, runs int
		var dur int64
		var cost float64
		if err := rows.Scan(&provider, &tier, &prs, &runs, &dur, &cost); err != nil {
			return fmt.Errorf("%w: scan rollup tier: %v", ErrUnavailable, err)
		}
		st := ensure(provider, tier)
		st.PRCount += prs
		st.VMRuns += runs
		st.DurationSeconds += dur
		st.TotalCostUSD += cost
	}
	return rows.Err()
}
