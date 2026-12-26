// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	maxCloudVMsLimit      = 1000
	maxHourlyCostUSD      = 1000.0
	maxCloudSpendCapUSD   = 1000000.0
	localLabProviderName  = "proxmox"
	localHyperVProvider   = "hyperv"
	cloudGuardLockKey     = "runner-vm-cloud-guard"
	cloudGuardLockSeed    = 11
	cloudSpendWindowDay   = 24 * time.Hour
	cloudSpendWindowMonth = 30 * 24 * time.Hour
)

// CloudGuardrailOptions defines optional cross-region cloud VM concurrency and
// rolling 24h/30d spend caps plus per-VM hourly rate accounting enforced
// atomically when reserving a runner VM. Zero disables each field.
type CloudGuardrailOptions struct {
	MaxCloudVMs          int
	HourlyCostUSD        float64
	DailySpendCapUSD     float64
	MonthlySpendCapUSD   float64
	MaxConcurrentVMs     int
	MaxRepoConcurrentVMs int
}

// Valid reports whether all guardrail values are finite and within bounds.
func (o CloudGuardrailOptions) Valid() bool {
	return o.MaxCloudVMs >= 0 && o.MaxCloudVMs <= maxCloudVMsLimit &&
		o.MaxConcurrentVMs >= 0 && o.MaxConcurrentVMs <= maxCloudVMsLimit &&
		o.MaxRepoConcurrentVMs >= 0 && o.MaxRepoConcurrentVMs <= maxCloudVMsLimit &&
		validNonNegativeMoney(o.HourlyCostUSD, maxHourlyCostUSD) &&
		validNonNegativeMoney(o.DailySpendCapUSD, maxCloudSpendCapUSD) &&
		validNonNegativeMoney(o.MonthlySpendCapUSD, maxCloudSpendCapUSD)
}

// Enabled reports whether any cloud or provider concurrency guardrail or cost rate is configured.
func (o CloudGuardrailOptions) Enabled() bool {
	return o.MaxCloudVMs > 0 || o.HourlyCostUSD > 0 || o.DailySpendCapUSD > 0 || o.MonthlySpendCapUSD > 0 ||
		o.MaxConcurrentVMs > 0 || o.MaxRepoConcurrentVMs > 0
}

// HasCloudCaps reports whether any blocking cloud concurrency or spend cap is enabled.
func (o CloudGuardrailOptions) HasCloudCaps() bool {
	return o.MaxCloudVMs > 0 || o.DailySpendCapUSD > 0 || o.MonthlySpendCapUSD > 0
}

// HasConcurrencyCaps reports whether any provider/location or per-repo VM concurrency cap is enabled.
func (o CloudGuardrailOptions) HasConcurrencyCaps() bool {
	return o.MaxConcurrentVMs > 0 || o.MaxRepoConcurrentVMs > 0
}

// HasCaps reports whether any blocking cloud, spend, or concurrency cap is enabled.
func (o CloudGuardrailOptions) HasCaps() bool {
	return o.HasCloudCaps() || o.HasConcurrencyCaps()
}

func validNonNegativeMoney(v, maxAllowed float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= maxAllowed
}

var localLabProviders = []string{localLabProviderName, localHyperVProvider}

// IsCloudProvider reports whether provider is a remote cloud provider subject
// to cross-region cloud VM concurrency and spend accounting.
func IsCloudProvider(provider string) bool {
	return provider != "" && provider != localLabProviderName && provider != localHyperVProvider
}

// CloudSpendSummary captures active cloud VM count and rolling 24h/30d
// estimated USD spend computed from the Postgres runner_vms ledger.
type CloudSpendSummary struct {
	ActiveCloudVMs int       `json:"active_cloud_vms"`
	Spend24hUSD    float64   `json:"spend_24h_usd"`
	Spend30dUSD    float64   `json:"spend_30d_usd"`
	MeasuredAt     time.Time `json:"measured_at"`
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// CountActiveCloudRunnerVMs counts active (non-released) cloud runner VMs
// across all cloud providers and regions.
func (s *Store) CountActiveCloudRunnerVMs(ctx context.Context) (int, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return 0, ErrInvalid
	}
	var active int
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM runner_vms WHERE NOT (provider = ANY($1::text[])) AND state <> 'released'`,
		localLabProviders).Scan(&active); err != nil {
		return 0, fmt.Errorf("%w: count active cloud runner VMs: %v", ErrUnavailable, err)
	}
	return active, nil
}

// CloudSpendSummary returns the current active cloud VM count and rolling
// 24-hour and 30-day estimated USD spend from the runner_vms ledger. When now
// is zero, PostgreSQL's clock_timestamp() is used.
func (s *Store) CloudSpendSummary(ctx context.Context, now time.Time) (CloudSpendSummary, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return CloudSpendSummary{}, ErrInvalid
	}
	return queryCloudSpendSummary(ctx, s.pool, now)
}

func queryCloudSpendSummary(ctx context.Context, q rowQuerier, now time.Time) (CloudSpendSummary, error) {
	measuredAt := now.UTC()
	if now.IsZero() {
		if err := q.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&measuredAt); err != nil {
			return CloudSpendSummary{}, fmt.Errorf("%w: cloud spend clock: %v", ErrUnavailable, err)
		}
		measuredAt = measuredAt.UTC()
	}
	dayStart := measuredAt.Add(-cloudSpendWindowDay)
	monthStart := measuredAt.Add(-cloudSpendWindowMonth)
	var summary CloudSpendSummary
	summary.MeasuredAt = measuredAt
	err := q.QueryRow(ctx, `SELECT
		COUNT(*) FILTER (WHERE state <> 'released'),
		COALESCE(SUM(
			CASE WHEN hourly_cost_usd > 0 AND COALESCE(ended_at, $2) > $3 AND created_at < $2 THEN
				GREATEST(0::double precision,
					EXTRACT(EPOCH FROM (LEAST(COALESCE(ended_at, $2), $2) - GREATEST(created_at, $3))))
					* hourly_cost_usd / 3600.0
			ELSE 0::double precision END
		), 0::double precision),
		COALESCE(SUM(
			CASE WHEN hourly_cost_usd > 0 AND COALESCE(ended_at, $2) > $4 AND created_at < $2 THEN
				GREATEST(0::double precision,
					EXTRACT(EPOCH FROM (LEAST(COALESCE(ended_at, $2), $2) - GREATEST(created_at, $4))))
					* hourly_cost_usd / 3600.0
			ELSE 0::double precision END
		), 0::double precision)
		FROM runner_vms
		WHERE NOT (provider = ANY($1::text[]))
			AND (state <> 'released' OR (hourly_cost_usd > 0 AND COALESCE(ended_at, $2) > $4))`,
		localLabProviders, measuredAt, dayStart, monthStart).Scan(
		&summary.ActiveCloudVMs, &summary.Spend24hUSD, &summary.Spend30dUSD)
	if err != nil {
		return CloudSpendSummary{}, fmt.Errorf("%w: query cloud spend summary: %v", ErrUnavailable, err)
	}
	summary.Spend24hUSD = roundUSD6(summary.Spend24hUSD)
	summary.Spend30dUSD = roundUSD6(summary.Spend30dUSD)
	return summary, nil
}

func roundUSD6(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}

// ReserveRunnerVMWithGuardrails reserves a disposable runner VM while
// atomically enforcing optional cross-region cloud concurrency and 24h/30d
// spend caps and recording hourly_cost_usd for ledger accounting.
func (s *Store) ReserveRunnerVMWithGuardrails(
	ctx context.Context,
	actor string,
	in RunnerVMInput,
	unclaimedLease time.Duration,
	guard CloudGuardrailOptions,
) (RunnerVM, bool, error) {
	return s.reserveRunnerVM(ctx, actor, in, unclaimedLease, guard)
}
