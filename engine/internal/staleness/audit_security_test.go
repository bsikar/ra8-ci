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
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStalenessRefusesRedirectsAndProtectsToken(t *testing.T) {
	var redirectHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9"}`))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	t.Setenv("GITHUB_TOKEN", "ghp-test-secret-token")

	// Intentionally supply a raw caller http.Client with no CheckRedirect;
	// stalenessResolver must clone and enforce http.ErrUseLastResponse.
	callerClient := &http.Client{}
	r := &stalenessResolver{
		client:        callerClient,
		now:           func() time.Time { return time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC) },
		githubBaseURL: redirectSrv.URL,
		pypiBaseURL:   redirectSrv.URL,
		goDevBaseURL:  redirectSrv.URL,
	}

	pins := []stalenessPin{
		{Authority: "gh", Name: "tool", Pinned: "1.0.0", Upstream: "https://github.com/org/repo", Latest: "1.0.0", Age: "2d", Status: "current"},
		{Authority: "py", Name: "pkg", Pinned: "1.0.0", Upstream: "https://pypi.org/project/pkg/", Latest: "1.0.0", Age: "2d", Status: "current"},
		{Authority: "go", Name: "go", Pinned: "1.24.0", Upstream: "https://go.dev/dl/", Latest: "1.24.0", Age: "2d", Status: "current"},
		{Authority: "web", Name: "web", Pinned: "1.0.0", Upstream: redirectSrv.URL + "/item", Latest: "1.0.0", Age: "2d", Status: "current"},
	}

	for _, pin := range pins {
		res := r.Query(context.Background(), pin)
		if res.Status != "snapshot" || res.Latest != pin.Latest {
			t.Fatalf("pin %s: expected snapshot fallback on redirect, got %+v", pin.Name, res)
		}
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times; redirects must be refused", redirectHits.Load())
	}
	if callerClient.CheckRedirect != nil || callerClient.Timeout != 0 {
		t.Fatalf("caller http.Client was mutated by resolver")
	}
}

func TestStalenessRejectsOversizedHTTPBodyAndFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tag_name":"` + strings.Repeat("a", maxStalenessRespBytes+128) + `"}`))
	}))
	defer srv.Close()

	r := &stalenessResolver{
		client:        srv.Client(),
		githubBaseURL: srv.URL,
	}
	pin := stalenessPin{
		Authority: "gh",
		Name:      "big",
		Pinned:    "1.0.0",
		Upstream:  "https://github.com/org/repo",
		Latest:    "1.0.0",
		Age:       "3d",
		Status:    "current",
	}
	res := r.Query(context.Background(), pin)
	if res.Status != "snapshot" || res.Latest != "1.0.0" {
		t.Fatalf("expected snapshot fallback on oversized response, got %+v", res)
	}

	dir := t.TempDir()
	bigInv := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigInv, bytes.Repeat([]byte(" "), maxInventoryBytes+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(bigInv); err == nil {
		t.Fatal("expected oversized inventory file to be rejected")
	}

	if runtime.GOOS != "windows" {
		realInv := filepath.Join(dir, "real.json")
		if err := os.WriteFile(realInv, []byte(`{"pins":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		linkInv := filepath.Join(dir, "link.json")
		if err := os.Symlink(realInv, linkInv); err != nil {
			t.Fatal(err)
		}
		if _, err := load(linkInv); err == nil {
			t.Fatal("expected symlink inventory file to be rejected")
		}
	}
}

func TestStalenessNilGuardsAndPathValidation(t *testing.T) {
	var nilResolver *stalenessResolver
	pin := stalenessPin{Name: "p", Pinned: "1.0", Latest: "1.0", Age: "1d", Status: "current", Upstream: "https://github.com/a/b"}

	if res := nilResolver.Query(context.Background(), pin); res.Status != "snapshot" {
		t.Fatalf("nil resolver Query = %+v, want snapshot", res)
	}
	if res := newResolver().Query(nil, pin); res.Status != "snapshot" {
		t.Fatalf("nil ctx Query = %+v, want snapshot", res)
	}
	if inv := nilResolver.ResolveInventory(context.Background(), nil); inv == nil || len(inv.Pins) != 0 {
		t.Fatalf("nil ResolveInventory = %+v", inv)
	}
	if inv := filterInventory(nil, "a", true); inv == nil || len(inv.Pins) != 0 {
		t.Fatalf("nil filterInventory = %+v", inv)
	}
	if err := renderTable(nil, nil); err == nil {
		t.Fatal("expected renderTable(nil, nil) error")
	}
	if err := renderJSON(nil, nil); err == nil {
		t.Fatal("expected renderJSON(nil, nil) error")
	}
	var buf bytes.Buffer
	if err := renderTable(&buf, nil); err != nil {
		t.Fatalf("renderTable(&buf, nil): %v", err)
	}
	if err := renderJSON(&buf, nil); err != nil {
		t.Fatalf("renderJSON(&buf, nil): %v", err)
	}

	for _, bad := range []string{
		"https://github.com/../secret",
		"https://github.com/org/..",
		"https://github.com/org/repo?foo=bar",
		"https://github.com/org/.",
	} {
		if _, _, err := parseGitHubRepo(bad); err == nil {
			t.Fatalf("expected parseGitHubRepo(%q) to fail", bad)
		}
	}
}

func TestStalenessResolveInventoryConcurrentRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"tag_name":     "v2.0.0",
			"published_at": "2026-10-15T00:00:00Z",
		})
	}))
	defer srv.Close()

	r := &stalenessResolver{
		client:        &http.Client{Transport: srv.Client().Transport},
		now:           func() time.Time { return time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC) },
		githubBaseURL: srv.URL,
	}

	pins := make([]stalenessPin, 16)
	for i := range pins {
		pins[i] = stalenessPin{
			Authority: "gh",
			Name:      "dep",
			Pinned:    "1.0.0",
			Upstream:  "https://github.com/org/repo",
			Latest:    "1.0.0",
			Age:       "0d",
			Status:    "current",
		}
	}
	resolved := r.ResolveInventory(context.Background(), &inventory{Pins: pins})
	if len(resolved.Pins) != len(pins) {
		t.Fatalf("got %d pins, want %d", len(resolved.Pins), len(pins))
	}
	for i, p := range resolved.Pins {
		if p.Latest != "2.0.0" || p.Status != "stale" || p.Age != "5d" {
			t.Fatalf("pin[%d] = %+v, want latest=2.0.0 stale 5d", i, p)
		}
	}
}
