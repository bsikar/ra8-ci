// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/dashboard"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type fakeDashboardAuth struct {
	allow     bool
	principal string
	repos     []string
}

func (f fakeDashboardAuth) Authorize(_ *http.Request, repo, _ string) (string, error) {
	if !f.allow {
		return "", store.ErrDenied
	}
	p := f.principal
	if p == "" {
		p = "observer-1"
	}
	if len(f.repos) == 0 {
		return p, nil
	}
	for _, r := range f.repos {
		if r == "*" || r == repo {
			return p, nil
		}
	}
	return "", store.ErrDenied
}

func (f fakeDashboardAuth) AuthorizeDashboardRead(*http.Request) (string, error) {
	if f.allow {
		if f.principal != "" {
			return f.principal, nil
		}
		return "observer-1", nil
	}
	return "", store.ErrDenied
}

func (f fakeDashboardAuth) AuthorizeDashboardReadRepositories(*http.Request) (string, []string, error) {
	if !f.allow {
		return "", nil, store.ErrDenied
	}
	p := f.principal
	if p == "" {
		p = "observer-1"
	}
	if len(f.repos) == 0 {
		return p, []string{"*"}, nil
	}
	return p, f.repos, nil
}

type fakeAuditRecorder struct {
	denials int
	targets []string
}

func (f *fakeAuditRecorder) AuditDenied(_ context.Context, _, _, target string) error {
	f.denials++
	f.targets = append(f.targets, target)
	return nil
}

type emptyDashboardReader struct{}

func (emptyDashboardReader) ListDashboardActiveVMs(context.Context) ([]store.DashboardVM, error) {
	return nil, nil
}
func (emptyDashboardReader) ListDashboardRecentCompletedVMs(context.Context, int) ([]store.DashboardVM, error) {
	return nil, nil
}
func (emptyDashboardReader) ListDashboardProviderStats(context.Context) ([]store.DashboardProviderStat, error) {
	return nil, nil
}

type multiRepoDashboardStore struct {
	active []store.DashboardVM
	recent []store.DashboardVM
	stats  []store.DashboardProviderStat
	boards []board.Snapshot
	trends store.TelemetryTrendsResult
	costs  store.TelemetryCostsResult
}

func (m *multiRepoDashboardStore) ListDashboardActiveVMs(context.Context) ([]store.DashboardVM, error) {
	return m.active, nil
}
func (m *multiRepoDashboardStore) ListDashboardRecentCompletedVMs(context.Context, int) ([]store.DashboardVM, error) {
	return m.recent, nil
}
func (m *multiRepoDashboardStore) ListDashboardProviderStats(context.Context) ([]store.DashboardProviderStat, error) {
	return m.stats, nil
}
func (m *multiRepoDashboardStore) ListDashboardBoards(context.Context) ([]board.Snapshot, error) {
	return m.boards, nil
}
func (m *multiRepoDashboardStore) QueryTelemetryTrends(_ context.Context, q store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error) {
	if q.Repository == "" {
		return m.trends, nil
	}
	out := store.TelemetryTrendsResult{
		Points:  []telemetry.Point{},
		Rollups: []store.TelemetryDailyRollup{},
		Targets: []store.TelemetryTargetRef{},
		Alerts:  []telemetry.RegressionAlert{},
	}
	for _, pt := range m.trends.Points {
		if pt.Repository == q.Repository {
			out.Points = append(out.Points, pt)
		}
	}
	for _, t := range m.trends.Targets {
		if t.Repository == q.Repository {
			out.Targets = append(out.Targets, t)
		}
	}
	for _, a := range m.trends.Alerts {
		if a.Repository == q.Repository {
			out.Alerts = append(out.Alerts, a)
		}
	}
	return out, nil
}
func (m *multiRepoDashboardStore) QueryTelemetryCosts(_ context.Context, q store.TelemetryCostQuery) (store.TelemetryCostsResult, error) {
	if q.Repository == "" {
		return m.costs, nil
	}
	out := store.TelemetryCostsResult{
		PRCosts:         []store.PRCostSummary{},
		TierUtilization: []store.TierUtilizationStat{},
	}
	for _, pr := range m.costs.PRCosts {
		if pr.Repository == q.Repository {
			out.PRCosts = append(out.PRCosts, pr)
			out.TotalCostUSD += pr.TotalCostUSD
		}
	}
	if len(out.PRCosts) > 0 {
		out.AvgCostPerPRUSD = out.TotalCostUSD / float64(len(out.PRCosts))
	}
	return out, nil
}

func TestServerDashboardAuthorizationAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "controller-ra8-firmware-gcp.json"), []byte(`{
		"provider": "gcp",
		"max_concurrent_vms": 6,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"project_id": "ra8-ci-burst-example",
			"region": "us-central1",
			"machine_type": "c3d-standard-8",
			"provisioning_model": "SPOT"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	dh, err := dashboard.NewHandler(emptyDashboardReader{}, dashboard.Config{ConfigDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	auditRec := &fakeAuditRecorder{}
	s := &Server{
		auth:      fakeDashboardAuth{allow: false},
		audit:     auditRec,
		dashboard: dh,
		mux:       http.NewServeMux(),
	}
	s.mux.HandleFunc("/dashboard", s.handleDashboard)
	s.mux.HandleFunc("/dashboard/", s.handleDashboard)

	// Denied certificate -> 403 + audited.
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied GET /dashboard/api/overview = %d, want 403", rec.Code)
	}
	if auditRec.denials != 1 {
		t.Fatalf("expected 1 audited denial, got %d", auditRec.denials)
	}

	// Non-GET refused even before authorization -> 405.
	recPost := httptest.NewRecorder()
	s.Handler().ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/dashboard/api/overview", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /dashboard/api/overview = %d, want 405", recPost.Code)
	}

	// Authorized observer cert -> /dashboard redirects 308 -> /dashboard/, and /dashboard/api/overview -> 200.
	s.auth = fakeDashboardAuth{allow: true}
	recRedir := httptest.NewRecorder()
	s.Handler().ServeHTTP(recRedir, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if recRedir.Code != http.StatusPermanentRedirect || recRedir.Header().Get("Location") != "/dashboard/" {
		t.Fatalf("GET /dashboard = (%d, %q), want (308, /dashboard/)", recRedir.Code, recRedir.Header().Get("Location"))
	}

	recOK := httptest.NewRecorder()
	s.Handler().ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if recOK.Code != http.StatusOK {
		t.Fatalf("authorized GET /dashboard/api/overview = %d, want 200", recOK.Code)
	}
	var ov dashboard.Overview
	if err := json.Unmarshal(recOK.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode /dashboard/api/overview: %v", err)
	}
	if len(ov.Providers) != 1 || ov.Providers[0].Provider != "gcp" || ov.Providers[0].ConfiguredCapacity != 6 {
		t.Fatalf("unexpected providers from /dashboard/api/overview: %+v", ov.Providers)
	}

	// Embedded UI HTML/CSS/JS serve cleanly under /dashboard/.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/dashboard/", "ra8-ci Fleet"},
		{"/dashboard/app.css", "--bg: #0d1117"},
		{"/dashboard/app.js", "providerLabel"},
	} {
		r := httptest.NewRecorder()
		s.Handler().ServeHTTP(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), tc.want) {
			t.Fatalf("GET %s = (%d, missing %q)", tc.path, r.Code, tc.want)
		}
	}
}

func TestServerDashboardCrossRepoAuthorizationRA8CI469(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	for _, spec := range []struct {
		file string
		repo string
		prov string
		cap  int
	}{
		{"controller-ra8-firmware-azure.json", "ra8-firmware", "azure", 4},
		{"controller-ra8-emulator-gcp.json", "ra8-emulator", "gcp", 6},
	} {
		cfg := `{"provider":"` + spec.prov + `","max_concurrent_vms":` + string(rune('0'+spec.cap)) + `,"policy":{"repository":"` + spec.repo + `"}}`
		if err := os.WriteFile(filepath.Join(dir, spec.file), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ended := now.Add(-5 * time.Minute)
	st := &multiRepoDashboardStore{
		active: []store.DashboardVM{
			{ID: "vm-fw-1", Provider: "azure", InstanceID: "az-fw-1", VMName: "fw-1", Repository: "bsikar/ra8-firmware", State: "running", CreatedAt: now.Add(-2 * time.Minute), UpdatedAt: now, EstimatedCostUSD: 0.25},
			{ID: "vm-emu-1", Provider: "gcp", InstanceID: "gcp-emu-1", VMName: "emu-1", Repository: "bsikar/ra8-emulator", State: "running", CreatedAt: now.Add(-2 * time.Minute), UpdatedAt: now, EstimatedCostUSD: 0.99},
		},
		recent: []store.DashboardVM{
			{ID: "vm-fw-old", Provider: "azure", InstanceID: "az-fw-0", VMName: "fw-0", Repository: "bsikar/ra8-firmware", State: "released", Claimed: true, CreatedAt: now.Add(-15 * time.Minute), EndedAt: &ended, UpdatedAt: ended, EstimatedCostUSD: 0.10},
			{ID: "vm-emu-old", Provider: "gcp", InstanceID: "gcp-emu-0", VMName: "emu-0", Repository: "bsikar/ra8-emulator", State: "released", Claimed: true, CreatedAt: now.Add(-15 * time.Minute), EndedAt: &ended, UpdatedAt: ended, EstimatedCostUSD: 0.80},
		},
		stats: []store.DashboardProviderStat{
			{Provider: "azure", ActiveTotal: 1, Running: 1, Completed24h: 1, Spend24hUSD: 0.35},
			{Provider: "gcp", ActiveTotal: 1, Running: 1, Completed24h: 1, Spend24hUSD: 1.79},
		},
		boards: []board.Snapshot{
			{BoardID: "ek-ra8d2", Phase: board.Quarantined, Generation: 3, AgentHighWater: 3},
		},
		trends: store.TelemetryTrendsResult{
			Points: []telemetry.Point{
				{ID: "p-fw", Repository: "bsikar/ra8-firmware", Source: telemetry.SourceFirmware, Target: "ek_ra8d2::blink", CommitSHA: strings.Repeat("a", 40), CommitTimestamp: now.Add(-1 * time.Hour), RecordedAt: now.Add(-1 * time.Hour)},
				{ID: "p-emu", Repository: "bsikar/ra8-emulator", Source: "ra8-emulator", Target: "emu-cli-canary", CommitSHA: strings.Repeat("b", 40), CommitTimestamp: now.Add(-30 * time.Minute), RecordedAt: now.Add(-30 * time.Minute)},
			},
			Targets: []store.TelemetryTargetRef{
				{Repository: "bsikar/ra8-firmware", Source: telemetry.SourceFirmware, Target: "ek_ra8d2::blink"},
				{Repository: "bsikar/ra8-emulator", Source: "ra8-emulator", Target: "emu-cli-canary"},
			},
			Alerts: []telemetry.RegressionAlert{
				{Repository: "bsikar/ra8-firmware", Target: "ek_ra8d2::blink", Metric: "flash_bytes", Severity: "warning", Message: "fw flash grew"},
				{Repository: "bsikar/ra8-emulator", Target: "emu-cli-canary", Metric: "test_duration_ms", Severity: "danger", Message: "emu secret regression"},
			},
		},
		costs: store.TelemetryCostsResult{
			PRCosts: []store.PRCostSummary{
				{Repository: "bsikar/ra8-firmware", PRNumber: 11, VMRuns: 2, TotalCostUSD: 0.15, ProviderCosts: map[string]float64{"azure": 0.15}},
				{Repository: "bsikar/ra8-emulator", PRNumber: 99, VMRuns: 4, TotalCostUSD: 2.50, ProviderCosts: map[string]float64{"gcp": 2.50}},
			},
			TotalCostUSD:    2.65,
			AvgCostPerPRUSD: 1.325,
		},
	}

	dh, err := dashboard.NewHandler(st, dashboard.Config{
		ConfigDir:   dir,
		GitHubOwner: "bsikar",
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	auditRec := &fakeAuditRecorder{}
	s := &Server{
		auth: fakeDashboardAuth{
			allow:     true,
			principal: "fw-only-reader",
			repos:     []string{"bsikar/ra8-firmware"},
		},
		audit:     auditRec,
		dashboard: dh,
		mux:       http.NewServeMux(),
	}
	s.mux.HandleFunc("/dashboard", s.handleDashboard)
	s.mux.HandleFunc("/dashboard/", s.handleDashboard)

	// 1. Explicit cross-repository queries must be denied 403 + audited across all dashboard API routes.
	for _, endpoint := range []string{
		"/dashboard/api/overview?repository=bsikar/ra8-emulator",
		"/dashboard/api/telemetry/trends?repository=bsikar/ra8-emulator",
		"/dashboard/api/telemetry/costs?repository=bsikar/ra8-emulator",
		"/dashboard/api/pipeline-health?repository=bsikar/ra8-emulator",
		"/dashboard/api/cache-savings?repository=bsikar/ra8-emulator",
		"/dashboard/api/spot-recovery?repository=bsikar/ra8-emulator",
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, endpoint, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("single-repo principal GET %s = %d, want 403 (body=%s)", endpoint, rec.Code, rec.Body.String())
		}
	}
	if auditRec.denials != 6 {
		t.Fatalf("expected 6 audited cross-repo denials, got %d", auditRec.denials)
	}

	// 2. Unfiltered /dashboard/api/overview must leak ZERO ra8-emulator data or fleet-wide HIL boards.
	recOv := httptest.NewRecorder()
	s.Handler().ServeHTTP(recOv, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if recOv.Code != http.StatusOK {
		t.Fatalf("GET /dashboard/api/overview = %d, want 200", recOv.Code)
	}
	if strings.Contains(recOv.Body.String(), "ra8-emulator") || strings.Contains(recOv.Body.String(), "gcp-emu") || strings.Contains(recOv.Body.String(), "ek-ra8d2") {
		t.Fatalf("scoped overview leaked unauthorized repo or fleet boards: %s", recOv.Body.String())
	}
	var ov dashboard.Overview
	if err := json.Unmarshal(recOv.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.ActiveVMs) != 1 || ov.ActiveVMs[0].Repository != "bsikar/ra8-firmware" {
		t.Fatalf("expected only firmware active VM, got %+v", ov.ActiveVMs)
	}
	if len(ov.RecentVMs) != 1 || ov.RecentVMs[0].Repository != "bsikar/ra8-firmware" {
		t.Fatalf("expected only firmware recent VM, got %+v", ov.RecentVMs)
	}
	if len(ov.Boards) != 0 {
		t.Fatalf("scoped single-repo principal should not see fleet-wide boards: %+v", ov.Boards)
	}

	// 3. Unfiltered /dashboard/api/telemetry/trends & /costs return ONLY bsikar/ra8-firmware.
	recTr := httptest.NewRecorder()
	s.Handler().ServeHTTP(recTr, httptest.NewRequest(http.MethodGet, "/dashboard/api/telemetry/trends", nil))
	if recTr.Code != http.StatusOK || strings.Contains(recTr.Body.String(), "ra8-emulator") || !strings.Contains(recTr.Body.String(), "ek_ra8d2::blink") {
		t.Fatalf("scoped telemetry trends leaked or omitted data: (%d) %s", recTr.Code, recTr.Body.String())
	}
	recCo := httptest.NewRecorder()
	s.Handler().ServeHTTP(recCo, httptest.NewRequest(http.MethodGet, "/dashboard/api/telemetry/costs", nil))
	if recCo.Code != http.StatusOK || strings.Contains(recCo.Body.String(), "ra8-emulator") || !strings.Contains(recCo.Body.String(), "bsikar/ra8-firmware") {
		t.Fatalf("scoped telemetry costs leaked or omitted data: (%d) %s", recCo.Code, recCo.Body.String())
	}

	// 4. Multi-repo principal sees both authorized repos, still denied unauthorized 3rd repo.
	s.auth = fakeDashboardAuth{
		allow:     true,
		principal: "multi-reader",
		repos:     []string{"bsikar/ra8-firmware", "bsikar/ra8-emulator"},
	}
	recMulti := httptest.NewRecorder()
	s.Handler().ServeHTTP(recMulti, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if recMulti.Code != http.StatusOK {
		t.Fatalf("multi-repo GET /dashboard/api/overview = %d", recMulti.Code)
	}
	if !strings.Contains(recMulti.Body.String(), "bsikar/ra8-firmware") || !strings.Contains(recMulti.Body.String(), "bsikar/ra8-emulator") {
		t.Fatalf("multi-repo overview missing authorized repos: %s", recMulti.Body.String())
	}
	recThird := httptest.NewRecorder()
	s.Handler().ServeHTTP(recThird, httptest.NewRequest(http.MethodGet, "/dashboard/api/telemetry/trends?repository=otherorg/private", nil))
	if recThird.Code != http.StatusForbidden {
		t.Fatalf("multi-repo principal unauthorized 3rd repo = %d, want 403", recThird.Code)
	}

	// 5. Fleet-wide wildcard "*" principal sees all repos + HIL boards + explicit repo query.
	s.auth = fakeDashboardAuth{
		allow:     true,
		principal: "fleet-observer",
		repos:     []string{"*"},
	}
	recFleet := httptest.NewRecorder()
	s.Handler().ServeHTTP(recFleet, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if recFleet.Code != http.StatusOK {
		t.Fatalf("fleet GET /dashboard/api/overview = %d", recFleet.Code)
	}
	var fleetOv dashboard.Overview
	if err := json.Unmarshal(recFleet.Body.Bytes(), &fleetOv); err != nil {
		t.Fatal(err)
	}
	if len(fleetOv.ActiveVMs) != 2 || len(fleetOv.Boards) != 1 {
		t.Fatalf("fleet overview expected 2 active VMs and 1 HIL board, got active=%d boards=%d", len(fleetOv.ActiveVMs), len(fleetOv.Boards))
	}
	recFleetEmu := httptest.NewRecorder()
	s.Handler().ServeHTTP(recFleetEmu, httptest.NewRequest(http.MethodGet, "/dashboard/api/telemetry/trends?repository=bsikar/ra8-emulator", nil))
	if recFleetEmu.Code != http.StatusOK || !strings.Contains(recFleetEmu.Body.String(), "emu-cli-canary") {
		t.Fatalf("fleet principal explicit repo query = (%d) %s", recFleetEmu.Code, recFleetEmu.Body.String())
	}
}
