// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package staleness

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultInventory(t *testing.T) {
	inv, err := Load("")
	if err != nil {
		t.Fatalf("Load default inventory: %v", err)
	}
	if len(inv.Pins) == 0 {
		t.Fatal("expected non-empty default pin inventory")
	}
}

func TestLoadCustomInventory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(path, []byte(`{"pins":[{"authority":"test","name":"pkg","pinned":"1.0","latest":"1.1","age":"30d","status":"stale"}]}`), 0644); err != nil {
		t.Fatal(err)
	}

	inv, err := Load(path)
	if err != nil {
		t.Fatalf("Load custom inventory: %v", err)
	}
	if len(inv.Pins) != 1 || inv.Pins[0].Name != "pkg" {
		t.Fatalf("unexpected custom inventory pins: %+v", inv.Pins)
	}
}

func TestGitHubAuthority(t *testing.T) {
	nowFixed := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/repos/owner/repo/releases/latest") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name":     "v1.40.0",
			"published_at": "2026-10-10T12:00:00Z",
		})
	}))
	defer ts.Close()

	resolver := &Resolver{
		client:        ts.Client(),
		now:           func() time.Time { return nowFixed },
		githubBaseURL: ts.URL,
	}

	// Case 1: Pinned is current
	pinCurrent := Pin{
		Authority: "host toolchain",
		Name:      "test-tool",
		Pinned:    "1.40.0",
		Upstream:  "https://github.com/owner/repo",
		Latest:    "1.39.0",
		Age:       "0d",
		Status:    "snapshot",
	}
	res := resolver.Query(context.Background(), pinCurrent)
	if res.Latest != "1.40.0" {
		t.Errorf("latest = %q; want 1.40.0", res.Latest)
	}
	if res.Status != "current" {
		t.Errorf("status = %q; want current", res.Status)
	}
	if res.Age != "10d" {
		t.Errorf("age = %q; want 10d", res.Age)
	}

	// Case 2: Pinned is stale
	pinStale := Pin{
		Authority: "host toolchain",
		Name:      "test-tool",
		Pinned:    "1.38.0",
		Upstream:  "https://github.com/owner/repo",
		Latest:    "1.38.0",
		Age:       "0d",
		Status:    "snapshot",
	}
	resStale := resolver.Query(context.Background(), pinStale)
	if resStale.Latest != "1.40.0" {
		t.Errorf("latest = %q; want 1.40.0", resStale.Latest)
	}
	if resStale.Status != "stale" {
		t.Errorf("status = %q; want stale", resStale.Status)
	}
}

func TestPyPIAuthority(t *testing.T) {
	nowFixed := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/pypi/ruff/json") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"info": map[string]any{
				"version": "0.15.20",
			},
			"releases": map[string]any{
				"0.15.20": []map[string]any{
					{
						"upload_time_iso_8601": "2026-10-15T12:00:00Z",
					},
				},
			},
		})
	}))
	defer ts.Close()

	resolver := &Resolver{
		client:      ts.Client(),
		now:         func() time.Time { return nowFixed },
		pypiBaseURL: ts.URL,
	}

	pin := Pin{
		Authority: "Python packages",
		Name:      "ruff",
		Pinned:    "0.15.19",
		Upstream:  "https://pypi.org/project/ruff",
		Latest:    "0.15.19",
		Age:       "0d",
		Status:    "snapshot",
	}
	res := resolver.Query(context.Background(), pin)
	if res.Latest != "0.15.20" {
		t.Errorf("latest = %q; want 0.15.20", res.Latest)
	}
	if res.Status != "stale" {
		t.Errorf("status = %q; want stale", res.Status)
	}
	if res.Age != "5d" {
		t.Errorf("age = %q; want 5d", res.Age)
	}
}

func TestGoDevAuthority(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"version": "go1.28.0", "stable": false},
			{"version": "go1.27.2", "stable": true},
			{"version": "go1.26.1", "stable": true},
		})
	}))
	defer ts.Close()

	resolver := &Resolver{
		client:       ts.Client(),
		now:          time.Now,
		goDevBaseURL: ts.URL,
	}

	pin := Pin{
		Authority: "host toolchain",
		Name:      "go",
		Pinned:    "1.27.1",
		Upstream:  "https://go.dev/dl/",
		Latest:    "1.27.1",
		Age:       "0d",
		Status:    "snapshot",
	}
	res := resolver.Query(context.Background(), pin)
	if res.Latest != "1.27.2" {
		t.Errorf("latest = %q; want 1.27.2", res.Latest)
	}
	if res.Status != "stale" {
		t.Errorf("status = %q; want stale", res.Status)
	}
}

func TestGenericHTTPAuthority(t *testing.T) {
	nowFixed := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", "Sun, 18 Oct 2026 12:00:00 GMT")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	resolver := &Resolver{
		client: ts.Client(),
		now:    func() time.Time { return nowFixed },
	}

	pin := Pin{
		Authority: "vendored SOUP",
		Name:      "custom-lib",
		Pinned:    "1.0.0",
		Upstream:  ts.URL,
		Latest:    "1.0.0",
		Age:       "0d",
		Status:    "current",
	}
	res := resolver.Query(context.Background(), pin)
	if res.Status != "snapshot" {
		t.Errorf("status = %q; want snapshot", res.Status)
	}
	if res.Latest != "1.0.0" {
		t.Errorf("latest = %q; want 1.0.0", res.Latest)
	}
	if res.Age != "2d" {
		t.Errorf("age = %q; want 2d", res.Age)
	}
}

func TestQueryFailurePreservesSnapshot(t *testing.T) {
	resolver := &Resolver{
		client: &http.Client{Timeout: 50 * time.Millisecond},
		now:    time.Now,
	}

	pin := Pin{
		Authority: "broken",
		Name:      "offline-tool",
		Pinned:    "1.0.0",
		Upstream:  "http://127.0.0.1:0/nonexistent",
		Latest:    "1.0.0",
		Age:       "15d",
		Status:    "current",
	}

	res := resolver.Query(context.Background(), pin)
	if res.Latest != "1.0.0" {
		t.Errorf("latest = %q; want 1.0.0", res.Latest)
	}
	if res.Age != "15d" {
		t.Errorf("age = %q; want 15d", res.Age)
	}
	if res.Status != "snapshot" {
		t.Errorf("status = %q; want snapshot", res.Status)
	}
}

func TestFiltering(t *testing.T) {
	inv := &Inventory{
		Pins: []Pin{
			{Authority: "host toolchain", Name: "go", Pinned: "1.0", Latest: "1.0", Status: "current"},
			{Authority: "host toolchain", Name: "zig", Pinned: "1.0", Latest: "2.0", Status: "stale"},
			{Authority: "Python packages", Name: "ruff", Pinned: "1.0", Latest: "2.0", Status: "stale"},
		},
	}

	// Filter by authority
	f1 := FilterInventory(inv, "Python packages", false)
	if len(f1.Pins) != 1 || f1.Pins[0].Name != "ruff" {
		t.Errorf("filter authority failed: %+v", f1.Pins)
	}

	// Filter only stale
	f2 := FilterInventory(inv, "", true)
	if len(f2.Pins) != 2 {
		t.Errorf("filter only-stale failed: %+v", f2.Pins)
	}

	// Combined filter
	f3 := FilterInventory(inv, "host toolchain", true)
	if len(f3.Pins) != 1 || f3.Pins[0].Name != "zig" {
		t.Errorf("combined filter failed: %+v", f3.Pins)
	}
}

func TestRunCommandExecution(t *testing.T) {
	var stdout, stderr bytes.Buffer
	ctx := context.Background()

	code := Run(ctx, []string{"--selftest"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("Run --selftest exit = %d; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "PASS") {
		t.Fatalf("expected PASS in stdout: %s", stdout.String())
	}

	// Run with mock resolver through runWithResolver
	nowFixed := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	mockResolver := &Resolver{
		client: &http.Client{Timeout: 50 * time.Millisecond},
		now:    func() time.Time { return nowFixed },
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithResolver(ctx, []string{"--authority", "zig", "--only-stale"}, &stdout, &stderr, mockResolver)
	if code != 0 {
		t.Fatalf("runWithResolver exit = %d; stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithResolver(ctx, []string{"--json"}, &stdout, &stderr, mockResolver)
	if code != 0 {
		t.Fatalf("runWithResolver --json exit = %d; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"pins"`) {
		t.Fatalf("expected json in stdout: %s", stdout.String())
	}
}
