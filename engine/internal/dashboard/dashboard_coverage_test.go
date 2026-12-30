// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type covScopedDashboardStore struct {
	active       []store.DashboardVM
	recent       []store.DashboardVM
	stats        []store.DashboardProviderStat
	trends       store.TelemetryTrendsResult
	costs        store.TelemetryCostsResult
	activeErr    error
	trendsErr    error
	costsErr     error
	scopedCalled bool
}

func (s *covScopedDashboardStore) ListDashboardActiveVMs(_ context.Context) ([]store.DashboardVM, error) {
	return s.active, s.activeErr
}

func (s *covScopedDashboardStore) ListDashboardRecentCompletedVMs(_ context.Context, _ int) ([]store.DashboardVM, error) {
	return s.recent, nil
}

func (s *covScopedDashboardStore) ListDashboardProviderStats(_ context.Context) ([]store.DashboardProviderStat, error) {
	return s.stats, nil
}

func (s *covScopedDashboardStore) ListDashboardActiveVMsForRepositories(_ context.Context, _ []string) ([]store.DashboardVM, error) {
	s.scopedCalled = true
	return s.active, s.activeErr
}

func (s *covScopedDashboardStore) ListDashboardRecentCompletedVMsForRepositories(_ context.Context, _ int, _ []string) ([]store.DashboardVM, error) {
	s.scopedCalled = true
	return s.recent, nil
}

func (s *covScopedDashboardStore) ListDashboardProviderStatsForRepositories(_ context.Context, _ []string) ([]store.DashboardProviderStat, error) {
	s.scopedCalled = true
	return s.stats, nil
}

func (s *covScopedDashboardStore) QueryTelemetryTrends(_ context.Context, _ store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error) {
	if s.trendsErr != nil {
		return store.TelemetryTrendsResult{}, s.trendsErr
	}
	return s.trends, nil
}

func (s *covScopedDashboardStore) QueryTelemetryCosts(_ context.Context, _ store.TelemetryCostQuery) (store.TelemetryCostsResult, error) {
	if s.costsErr != nil {
		return store.TelemetryCostsResult{}, s.costsErr
	}
	return s.costs, nil
}

// covPlainDashboardStore intentionally does NOT implement scopedStoreReader,
// exercising computeProviderStatsFromVMs fallback.
type covPlainDashboardStore struct {
	active []store.DashboardVM
	recent []store.DashboardVM
}

func (s *covPlainDashboardStore) ListDashboardActiveVMs(_ context.Context) ([]store.DashboardVM, error) {
	return s.active, nil
}

func (s *covPlainDashboardStore) ListDashboardRecentCompletedVMs(_ context.Context, _ int) ([]store.DashboardVM, error) {
	return s.recent, nil
}

func (s *covPlainDashboardStore) ListDashboardProviderStats(_ context.Context) ([]store.DashboardProviderStat, error) {
	return nil, nil
}

func TestAuthScopeHelpersAndScopedEndpointsCoverage(t *testing.T) {
	now := time.Now().UTC()
	fleet := FleetAuthScope("ops")
	if fleet.IsScoped() || !fleet.HasAnyAccess() || fleet.QueryRepositories("bsikar") != nil {
		t.Fatalf("unexpected FleetAuthScope behavior: %+v", fleet)
	}
	empty := NewAuthScope("nobody", nil)
	if empty.HasAnyAccess() {
		t.Fatal("empty restricted scope must not have access")
	}
	scoped := NewAuthScope("dev", []string{"bsikar/ra8-firmware", "ra8-ci"})
	qRepos := scoped.QueryRepositories("bsikar")
	if len(qRepos) < 3 {
		t.Fatalf("QueryRepositories = %v, want canonical + short variants", qRepos)
	}
	if _, ok := AuthScopeFromContext(nil); ok {
		t.Fatal("nil context must not return AuthScope")
	}

	claimed := now.Add(-10 * time.Minute)
	ended := now.Add(-2 * time.Minute)
	activeVMs := []store.DashboardVM{
		{ID: "vm-fw-1", Provider: "azure", Repository: "bsikar/ra8-firmware", State: "registered", Claimed: true, ClaimedAt: &claimed, CreatedAt: now.Add(-15 * time.Minute), UpdatedAt: now, HourlyCostUSD: 0.40},
		{ID: "vm-fw-run", Provider: "azure", Repository: "bsikar/ra8-firmware", State: "running", CreatedAt: now.Add(-8 * time.Minute), UpdatedAt: now, HourlyCostUSD: 0.40},
		{ID: "vm-fw-cln", Provider: "proxmox", Repository: "bsikar/ra8-firmware", State: "cloning", UnknownOutcome: true, CreatedAt: now.Add(-6 * time.Minute), UpdatedAt: now},
		{ID: "vm-fw-drn", Provider: "hyperv", Repository: "bsikar/ra8-firmware", State: "draining", CreatedAt: now.Add(-4 * time.Minute), UpdatedAt: now},
		{ID: "vm-emu-1", Provider: "gcp", Repository: "bsikar/ra8-emulator", State: "registered", CreatedAt: now.Add(-5 * time.Minute), UpdatedAt: now, HourlyCostUSD: 0.20},
	}
	recentVMs := []store.DashboardVM{
		{ID: "vm-fw-2", Provider: "azure", Repository: "bsikar/ra8-firmware", State: "released", Claimed: true, ClaimedAt: &claimed, EndedAt: &ended, CreatedAt: now.Add(-20 * time.Minute), UpdatedAt: ended, HourlyCostUSD: 0.50, EstimatedCostUSD: 0.15},
		{ID: "vm-fw-3", Provider: "proxmox", Repository: "bsikar/ra8-firmware", State: "released", EndedAt: &ended, CreatedAt: now.Add(-30 * time.Minute), UpdatedAt: ended},
		{ID: "vm-emu-2", Provider: "gcp", Repository: "bsikar/ra8-emulator", State: "released", EndedAt: &ended, CreatedAt: now.Add(-25 * time.Minute), UpdatedAt: ended, HourlyCostUSD: 0.30, EstimatedCostUSD: 0.10},
	}

	// 1. Plain store (non-scopedStoreReader) exercises computeProviderStatsFromVMs + handleOverview + handleHealthz + GitHubOwner.
	plainSt := &covPlainDashboardStore{active: activeVMs, recent: recentVMs}
	hPlain, err := NewHandler(plainSt, Config{
		GitHubOwner: "bsikar",
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHandler(plain): %v", err)
	}
	if hPlain.GitHubOwner() != "bsikar" {
		t.Fatalf("GitHubOwner = %q, want bsikar", hPlain.GitHubOwner())
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hPlain.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", w.Code)
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/overview", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hPlain.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/overview (scoped plain) = %d, want 200", w.Code)
	}
	var ov Overview
	if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if len(ov.ActiveVMs) != 4 {
		t.Fatalf("scoped ActiveVMs count = %d, want 4 (filtered out ra8-emulator)", len(ov.ActiveVMs))
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/overview?repository=bsikar/ra8-emulator", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hPlain.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("GET /api/overview unauthorized repo = %d, want 403", w.Code)
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/overview", nil).WithContext(WithAuthScope(context.Background(), empty))
	hPlain.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("GET /api/overview empty scope = %d, want 403", w.Code)
	}

	// 2. Scoped store + telemetry trends & costs (multi-repo merge, dedupe, cross-repo filtering, and error branches).
	scopedSt := &covScopedDashboardStore{
		active: activeVMs,
		recent: recentVMs,
		stats: []store.DashboardProviderStat{
			{Provider: "azure", ActiveTotal: 2, Completed24h: 2, Spend24hUSD: 0.4},
		},
		trends: store.TelemetryTrendsResult{
			Points: []telemetry.Point{
				{ID: "pt-1", Repository: "bsikar/ra8-firmware", Source: "ra8-firmware", Target: "ek-ra8d2", Branch: "dev", CommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ELFSections: telemetry.ELFSections{FlashBytes: 100000}, RecordedAt: now.Add(-2 * time.Hour)},
				{ID: "pt-2", Repository: "bsikar/ra8-firmware", Source: "ra8-firmware", Target: "ek-ra8d2", Branch: "dev", CommitSHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", ELFSections: telemetry.ELFSections{FlashBytes: 102000}, RecordedAt: now.Add(-1 * time.Hour)},
				{ID: "pt-3", Repository: "bsikar/ra8-emulator", Source: "ra8-emulator", Target: "cli", Branch: "dev", CommitSHA: "cccccccccccccccccccccccccccccccccccccccc", RecordedAt: now.Add(-30 * time.Minute)},
			},
			Rollups: []store.TelemetryDailyRollup{
				{BucketDate: now.Format("2006-01-02"), Repository: "bsikar/ra8-firmware", Source: "ra8-firmware", Target: "ek-ra8d2", SampleCount: 2},
				{BucketDate: now.Format("2006-01-02"), Repository: "bsikar/ra8-emulator", Source: "ra8-emulator", Target: "cli", SampleCount: 1},
			},
			Targets: []store.TelemetryTargetRef{
				{Repository: "bsikar/ra8-firmware", Source: "ra8-firmware", Target: "ek-ra8d2"},
				{Repository: "bsikar/ra8-emulator", Source: "ra8-emulator", Target: "cli"},
			},
			Alerts: []telemetry.RegressionAlert{
				{Repository: "bsikar/ra8-firmware", Target: "ek-ra8d2", Metric: "flash_bytes", Severity: "warning", Message: "flash +2KB"},
				{Repository: "bsikar/ra8-emulator", Target: "cli", Metric: "mips", Severity: "critical", Message: "secret"},
			},
		},
		costs: store.TelemetryCostsResult{
			PRCosts: []store.PRCostSummary{
				{Repository: "bsikar/ra8-firmware", PRNumber: 12, TotalCostUSD: 1.5, VMRuns: 2, ProviderCosts: map[string]float64{"azure": 1.5}},
				{Repository: "bsikar/ra8-emulator", PRNumber: 99, TotalCostUSD: 9.9, VMRuns: 5, ProviderCosts: map[string]float64{"gcp": 9.9}},
			},
			TierUtilization: []store.TierUtilizationStat{
				{Provider: "azure", VMRuns: 2, TotalCostUSD: 1.5},
			},
		},
	}
	hScoped, err := NewHandler(scopedSt, Config{
		GitHubOwner: "bsikar",
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHandler(scoped): %v", err)
	}

	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/overview", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !scopedSt.scopedCalled {
		t.Fatalf("scoped overview code=%d scopedCalled=%v", w.Code, scopedSt.scopedCalled)
	}

	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/telemetry/trends?days=7&limit=10", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped trends code=%d body=%s", w.Code, w.Body.String())
	}
	var tr store.TelemetryTrendsResult
	if err := json.Unmarshal(w.Body.Bytes(), &tr); err != nil {
		t.Fatalf("decode trends: %v", err)
	}
	if len(tr.Points) != 2 || len(tr.Alerts) != 1 || len(tr.Targets) != 1 {
		t.Fatalf("scoped trends leaked cross-repo items: pts=%d alerts=%d targets=%d", len(tr.Points), len(tr.Alerts), len(tr.Targets))
	}

	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/telemetry/trends?repository=bsikar/ra8-firmware", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped trends explicit repo code=%d", w.Code)
	}

	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/telemetry/trends?repository=bsikar/ra8-emulator", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unauthorized trends code=%d, want 403", w.Code)
	}

	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/telemetry/costs?days=7&limit=10", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped costs code=%d body=%s", w.Code, w.Body.String())
	}
	var cr store.TelemetryCostsResult
	if err := json.Unmarshal(w.Body.Bytes(), &cr); err != nil {
		t.Fatalf("decode costs: %v", err)
	}
	if len(cr.PRCosts) != 1 || cr.PRCosts[0].PRNumber != 12 {
		t.Fatalf("scoped costs = %+v, want only PR #12", cr.PRCosts)
	}

	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/telemetry/costs?repository=bsikar/ra8-emulator", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unauthorized costs code=%d, want 403", w.Code)
	}

	for _, ep := range []string{"/api/spot-recovery", "/api/pipeline-health", "/api/cache-savings"} {
		w = httptest.NewRecorder()
		r = httptest.NewRequest(http.MethodGet, ep+"?repository=bsikar/ra8-emulator", nil).WithContext(WithAuthScope(context.Background(), scoped))
		hScoped.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s unauthorized code=%d, want 403", ep, w.Code)
		}
	}

	scopedSt.trendsErr = errors.New("trends db err")
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/telemetry/trends", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("trends error code=%d, want 503", w.Code)
	}
	scopedSt.costsErr = errors.New("costs db err")
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/telemetry/costs", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("costs error code=%d, want 503", w.Code)
	}
	scopedSt.activeErr = errors.New("overview db err")
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/overview", nil).WithContext(WithAuthScope(context.Background(), scoped))
	hScoped.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("overview error code=%d, want 503", w.Code)
	}
}

type covStubProber struct {
	results map[string]HostProbeResult
}

func (p *covStubProber) Probe(_ context.Context, target hostProbeTarget) HostProbeResult {
	if res, ok := p.results[target.Name]; ok {
		return res
	}
	return HostProbeResult{Host: target.Name}
}

func TestCachedHostProberWarmAsyncProbeAndDrainNotes(t *testing.T) {
	inner := &covStubProber{
		results: map[string]HostProbeResult{
			"hv-1": {Host: "hv-1", Reachable: true, Draining: true, DrainNote: "Maintenance drain active"},
		},
	}
	p := newCachedHostProber(inner, 10*time.Second, time.Now)
	target := hostProbeTarget{Name: "hv-1", Role: "windows", Transport: "ssh", SSHHost: "hv1", DrainCheckScript: "/bin/true"}
	disabled := hostProbeTarget{Name: "hv-off", Disabled: true}
	p.WarmAsync([]hostProbeTarget{target, disabled})
	res := p.Probe(context.Background(), target)
	if !res.Reachable || !res.Draining {
		t.Fatalf("Probe(hv-1) = %+v, want reachable+draining", res)
	}

	var sshP sshDrainProber
	if r := sshP.Probe(context.Background(), hostProbeTarget{Name: "local", Transport: "local"}); r.Reachable {
		t.Fatalf("non-ssh target should not be reachable: %+v", r)
	}
	if r := sshP.Probe(context.Background(), hostProbeTarget{Name: "bad", Transport: "ssh", SSHHost: "-bad", DrainCheckScript: "x"}); r.ProbeError == "" {
		t.Fatalf("invalid ssh target should return ProbeError: %+v", r)
	}
	note := sanitizeDrainNote(true, []string{"drain_sentinel", "apollo_streaming", "low_free_memory", "low_free_disk", "memory_probe_failed", "disk_probe_failed", "custom_reason", ""})
	if note == "" {
		t.Fatal("expected non-empty sanitizeDrainNote")
	}
	if got := sanitizeDrainNote(true, []string{"  "}); got != "Draining" {
		t.Fatalf("sanitizeDrainNote empty reasons = %q, want Draining", got)
	}
	if got := sanitizeDrainNote(false, []string{"drain_sentinel"}); got != "" {
		t.Fatalf("sanitizeDrainNote(false) = %q, want empty", got)
	}
}
