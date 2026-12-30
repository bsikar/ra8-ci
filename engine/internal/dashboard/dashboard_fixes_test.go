// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

func TestDashboardTelemetryAlertSeverityMappingRA8CI525(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	st := &fakeTelemetryDashboardStore{
		trends: store.TelemetryTrendsResult{
			Alerts: []telemetry.RegressionAlert{
				{
					Repository: "bsikar/ra8-firmware",
					Target:     "ek_ra8d2::blink",
					Metric:     "flash_bytes",
					Severity:   "warn",
					Message:    "flash grew +6%",
				},
				{
					Repository: "bsikar/ra8-emulator",
					Target:     "emu-cli-canary",
					Metric:     "emulator_mips",
					Severity:   "danger",
					Message:    "MIPS dropped -22%",
				},
			},
		},
	}
	h, err := NewHandler(st, Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	gotByCat := make(map[string]string)
	for _, a := range ov.Alerts {
		gotByCat[a.Category] = a.Severity
	}
	if gotByCat["telemetry_regression_flash_bytes"] != "warning" {
		t.Fatalf("flash regression severity = %q, want %q", gotByCat["telemetry_regression_flash_bytes"], "warning")
	}
	if gotByCat["telemetry_regression_emulator_mips"] != "critical" {
		t.Fatalf("mips regression severity = %q, want %q", gotByCat["telemetry_regression_emulator_mips"], "critical")
	}
}

func TestDashboardAuthScopePreventsCrossOrgCollisionRA8CI469(t *testing.T) {
	scope := NewAuthScope("reader-a", []string{"orgA/firmware"})
	if !scope.AllowsRepo("orgA/firmware", "orgA") {
		t.Fatal("expected exact authorized repo orgA/firmware to be allowed")
	}
	if scope.AllowsRepo("orgB/firmware", "orgA") {
		t.Fatal("orgA/firmware grant must NOT authorize orgB/firmware")
	}
	if !scope.AllowsRepo("firmware", "orgA") {
		t.Fatal("expected short repo name with matching defaultOwner orgA to be allowed")
	}
	if scope.AllowsRepo("firmware", "orgB") {
		t.Fatal("short repo name under different defaultOwner orgB must NOT be allowed")
	}
	if scope.AllowsRepo("firmware", "") {
		t.Fatal("short repo name with empty defaultOwner must NOT match orgA/firmware")
	}

	// Verify cache overview scoping strips unauthorized repositories and recomputes totals.
	fleetCache := &CacheOverview{
		Enabled:         true,
		Backend:         "s3",
		Status:          "ok",
		Hits:            100,
		Misses:          20,
		HitRatePercent:  83.33,
		BytesDownloaded: 3000,
		StoredBytes:     9000,
		MaxBytes:        10000,
		Repositories: []CacheRepoOverview{
			{Repository: "orgA/firmware", Hits: 30, Misses: 10, HitRatePercent: 75, BytesDownloaded: 1000, StoredBytes: 2000, ObjectCount: 5},
			{Repository: "orgB/firmware", Hits: 70, Misses: 10, HitRatePercent: 87.5, BytesDownloaded: 2000, StoredBytes: 7000, ObjectCount: 9},
		},
	}
	scopedCache := filterCacheOverviewForScope(fleetCache, scope, "orgA")
	if scopedCache == nil || len(scopedCache.Repositories) != 1 || scopedCache.Repositories[0].Repository != "orgA/firmware" {
		t.Fatalf("unexpected scoped cache repositories: %+v", scopedCache)
	}
	if scopedCache.Hits != 30 || scopedCache.Misses != 10 || scopedCache.StoredBytes != 2000 {
		t.Fatalf("scoped cache leaked cross-repo totals: %+v", scopedCache)
	}
}

type blockingHostProber struct {
	unblock chan struct{}
	calls   atomic.Int32
	mu      sync.Mutex
	res     HostProbeResult
}

func (b *blockingHostProber) Probe(ctx context.Context, target hostProbeTarget) HostProbeResult {
	b.calls.Add(1)
	select {
	case <-b.unblock:
	case <-ctx.Done():
		return HostProbeResult{
			Host:       target.Name,
			Reachable:  false,
			ProbeError: "ssh probe timed out",
		}
	}
	b.mu.Lock()
	out := b.res
	b.mu.Unlock()
	out.Host = target.Name
	return out
}

func TestDashboardAsyncHostProberDoesNotStallOverviewRA8CI530(t *testing.T) {
	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	dir := t.TempDir()
	hvPath := filepath.Join(dir, "controller-ra8-firmware-hyperv.json")
	if err := os.WriteFile(hvPath, []byte(`{
		"provider": "hyperv",
		"max_concurrent_vms": 4,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"hosts": [
				{"name": "win-1", "role": "desktop", "transport": "ssh", "ssh_host": "192.0.2.10", "max_concurrent_vms": 2},
				{"name": "win-2", "role": "desktop", "transport": "ssh", "ssh_host": "192.0.2.11", "max_concurrent_vms": 2}
			]
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	prober := &blockingHostProber{
		unblock: make(chan struct{}),
		res: HostProbeResult{
			Reachable:      true,
			FreeMemoryMB:   16384,
			FreeDiskGB:     200,
			RunningVMCount: 1,
		},
	}
	h, err := NewHandler(&fakeStoreReader{}, Config{
		ConfigDir:  dir,
		HostProber: prober,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-prober.unblock:
		default:
			close(prober.unblock)
		}
		h.Close()
	})
	// Tighten coldWait for fast deterministic test execution.
	h.prober.coldWait = 15 * time.Millisecond

	// 1. Cold start with 2 stalled SSH hosts must return quickly (bounded shared coldWait),
	// never blocking 2 x 3s serially!
	start := time.Now()
	ov1, err := h.BuildOverview(context.Background())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("BuildOverview cold: %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("cold BuildOverview stalled for %v, expected non-blocking async probe", elapsed)
	}
	if len(ov1.Providers) != 1 || len(ov1.Providers[0].Hosts) != 2 {
		t.Fatalf("expected 1 hyperv provider with 2 hosts, got %+v", ov1.Providers)
	}
	for _, host := range ov1.Providers[0].Hosts {
		if host.ProbeError != "probe in progress" || host.StaleSince == nil {
			t.Fatalf("expected in-progress async status with stale_since on cold miss, got %+v", host)
		}
	}

	// 2. Unblock background probes and wait briefly for cache population.
	close(prober.unblock)
	deadline := time.Now().Add(2 * time.Second)
	var ov2 Overview
	for time.Now().Before(deadline) {
		ov2, err = h.BuildOverview(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(ov2.Providers[0].Hosts) == 2 && ov2.Providers[0].Hosts[0].Reachable && ov2.Providers[0].Hosts[1].Reachable {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ov2.Providers[0].Hosts[0].Reachable || !ov2.Providers[0].Hosts[1].Reachable {
		t.Fatalf("expected background probes to populate cache, got %+v", ov2.Providers[0].Hosts)
	}
	if ov2.Providers[0].Hosts[0].StaleSince != nil {
		t.Fatalf("fresh reachable host should not have stale_since set: %+v", ov2.Providers[0].Hosts[0])
	}

	// 3. Advance clock past TTL (15s) and verify expired entry returns cached data
	// immediately with StaleSince populated while kicking off background refresh.
	clockMu.Lock()
	curNow = curNow.Add(30 * time.Second)
	clockMu.Unlock()
	prober.mu.Lock()
	prober.res.FreeMemoryMB = 8192
	prober.mu.Unlock()

	ov3, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ov3.Providers[0].Hosts[0].Reachable || ov3.Providers[0].Hosts[0].StaleSince == nil {
		t.Fatalf("expected expired cache to serve cached reachable host with stale_since immediately, got %+v", ov3.Providers[0].Hosts[0])
	}
}

func TestSanitizeProbeErrorRA8CI530(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		stderr string
		want   string
	}{
		{"timeout_ctx", context.DeadlineExceeded, "", "ssh probe timed out"},
		{"timeout_stderr", errors.New("exit 255"), "ssh: connect to host 192.0.2.50 port 22: Connection timed out", "ssh probe timed out"},
		{"auth_denied", errors.New("exit 255"), "ci-admin@192.0.2.50: Permission denied (publickey).", "ssh authentication failed"},
		{"host_key", errors.New("exit 255"), "Host key verification failed.", "ssh host key verification failed"},
		{"conn_refused", errors.New("exit 255"), "ssh: connect to host 192.0.2.50 port 22: Connection refused", "ssh connection refused"},
		{"no_route", errors.New("exit 255"), "No route to host", "host network unreachable"},
		{"fallback", errors.New("exit 255"), "some raw internal detail /etc/secret/key", "host unreachable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeProbeError(tc.err, tc.stderr)
			if got != tc.want {
				t.Fatalf("sanitizeProbeError = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "192.0.2.50") || strings.Contains(got, "secret") || strings.Contains(got, "ci-admin") {
				t.Fatalf("sanitizeProbeError leaked raw stderr token: %q", got)
			}
		})
	}
}

func TestDashboardMultiControllerCapacityAggregationRA8CI530(t *testing.T) {
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	// Two controllers sharing Azure (4 + 4 max_concurrent_vms -> combined capacity 8).
	if err := os.WriteFile(filepath.Join(dir, "controller-ra8-firmware-azure.json"), []byte(`{
		"provider": "azure",
		"max_concurrent_vms": 4,
		"policy": {"repository": "ra8-firmware"}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "controller-ra8-emulator-azure.json"), []byte(`{
		"provider": "azure",
		"max_concurrent_vms": 4,
		"policy": {"repository": "ra8-emulator"}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Two controllers sharing ONE physical Hyper-V host win-desk (cap 2 -> deduplicated host pool cap 2).
	hvJSON := `{
		"provider": "hyperv",
		"max_concurrent_vms": 2,
		"policy": {"repository": "%s"},
		"provider_config": {
			"hosts": [{"name": "win-desk", "role": "desktop", "max_concurrent_vms": 2}]
		}
	}`
	if err := os.WriteFile(filepath.Join(dir, "controller-ra8-firmware-hyperv.json"), []byte(strings.ReplaceAll(hvJSON, "%s", "ra8-firmware")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "controller-ra8-emulator-hyperv.json"), []byte(strings.ReplaceAll(hvJSON, "%s", "ra8-emulator")), 0o600); err != nil {
		t.Fatal(err)
	}

	st := &fakeStoreReader{
		stats: []store.DashboardProviderStat{
			{Provider: "azure", ActiveTotal: 8, Running: 8},
			{Provider: "hyperv", ActiveTotal: 2, Running: 2},
		},
	}
	h, err := NewHandler(st, Config{ConfigDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byProv := make(map[string]ProviderView, len(ov.Providers))
	for _, p := range ov.Providers {
		byProv[p.Provider] = p
	}
	if byProv["azure"].ConfiguredCapacity != 8 {
		t.Fatalf("azure ConfiguredCapacity = %d, want 8 (sum of 4+4 controllers)", byProv["azure"].ConfiguredCapacity)
	}
	if byProv["hyperv"].ConfiguredCapacity != 2 {
		t.Fatalf("hyperv ConfiguredCapacity = %d, want 2 (deduplicated shared host cap)", byProv["hyperv"].ConfiguredCapacity)
	}
	if ov.Summary.TotalConfiguredCapacity != 10 {
		t.Fatalf("Summary.TotalConfiguredCapacity = %d, want 10", ov.Summary.TotalConfiguredCapacity)
	}
}

func TestDashboardStaticUIHardeningAndUXFixes(t *testing.T) {
	h, err := NewHandler(&fakeStoreReader{}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(path string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
		return rec.Body.String()
	}

	html := fetch("/")
	for _, want := range []string{
		`id="boards-section"`,
		`id="ops-health-section"`,
		`id="mcp-card"`,
		`id="pipeline-health-card"`,
		`id="spot-recovery-card"`,
		`id="cache-savings-card"`,
		`id="telemetry-error"`,
		`id="tel-chart-mips"`,
		`id="tel-chart-duration"`,
		`id="tel-tier-subtitle"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}
	if strings.Contains(html, "Tier 1 Azure Â· Tier 2 GCP Â· Tier 3 Proxmox Â· Tier 4 Hyper-V") {
		t.Error("index.html still contains hardcoded 4-tier subtitle")
	}

	css := fetch("/app.css")
	for _, want := range []string{".pill {", ".host-error-note {"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %q", want)
		}
	}

	appJS := fetch("/app.js")
	for _, want := range []string{
		`container: "Container"`,
		`normalizeAlertSeverity`,
		`renderBoards`,
		`renderOpsHealth`,
		`h.probe_error`,
		`unknown outcome`,
		`TELEMETRY_TICK_INTERVAL`,
		`syncFiltersToURL`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	if strings.Contains(appJS, `"provider-title"`) {
		t.Error("app.js still uses undefined class provider-title")
	}

	telJS := fetch("/telemetry.js")
	for _, want := range []string{
		`formatBytesKiB`,
		`formatDurationMS`,
		`formatXAxisTick`,
		`svgEl("title"`,
		`setTelemetryError`,
		`https://github.com/`,
		`updateTargetDropdownForSelectedRepo`,
		`els.mipsSvg`,
		`els.durationSvg`,
	} {
		if !strings.Contains(telJS, want) {
			t.Errorf("telemetry.js missing %q", want)
		}
	}
	if strings.Contains(telJS, "setInterval(") {
		t.Error("telemetry.js must not run its own setInterval loop (CI-09)")
	}
	if strings.Contains(telJS, `getElementById("refresh-now")`) {
		t.Error("telemetry.js must not attach duplicate #refresh-now listener (CI-09)")
	}
	if strings.Contains(telJS, "catch (_)") {
		t.Error("telemetry.js must not silently swallow fetch errors (CI-11)")
	}
	// Verify JSON encoding of Overview includes new fields cleanly.
	recOv := httptest.NewRecorder()
	h.ServeHTTP(recOv, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	var parsed map[string]any
	if err := json.Unmarshal(recOv.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode overview JSON: %v", err)
	}
}
