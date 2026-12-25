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
	"sync"
	"testing"
	"time"
)

func TestStalenessConcurrentResolveFilterRenderAndCancel(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/repos/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":     "v2.0.0",
				"published_at": now.Add(-48 * time.Hour).Format(time.RFC3339),
			})
		case strings.HasPrefix(r.URL.Path, "/pypi/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"version": "1.2.3"},
				"releases": map[string]any{
					"1.2.3": []map[string]any{{"upload_time_iso_8601": now.Add(-24 * time.Hour).Format(time.RFC3339)}},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/dl/"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"version": "go1.26.1", "stable": true},
			})
		case r.URL.Path == "/slow":
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	resolver := &stalenessResolver{
		client:        srv.Client(),
		now:           func() time.Time { return now },
		githubBaseURL: srv.URL,
		pypiBaseURL:   srv.URL,
		goDevBaseURL:  srv.URL,
	}

	inv := &inventory{
		Pins: []stalenessPin{
			{Authority: "github", Name: "tool-a", Pinned: "1.9.0", Upstream: "https://github.com/org/tool-a"},
			{Authority: "github", Name: "tool-b", Pinned: "2.0.0", Upstream: "https://github.com/org/tool-b"},
			{Authority: "pypi", Name: "ruff", Pinned: "1.2.3", Upstream: "https://pypi.org/project/ruff/"},
			{Authority: "go", Name: "go", Pinned: "1.25.0", Upstream: "https://go.dev/dl/"},
			{Authority: "unknown", Name: "custom", Pinned: "0.1.0", Upstream: srv.URL + "/missing"},
		},
	}

	// Resolve concurrently across 6 goroutines under -race.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resolved := resolver.ResolveInventory(context.Background(), inv)
			if resolved == nil || len(resolved.Pins) != len(inv.Pins) {
				t.Errorf("unexpected resolved inventory: %+v", resolved)
				return
			}
			filtered := filterInventory(resolved, "github", true)
			if len(filtered.Pins) != 1 || filtered.Pins[0].Name != "tool-a" {
				t.Errorf("filtered stale github = %+v", filtered.Pins)
			}
			var tbl, js bytes.Buffer
			if err := renderTable(&tbl, resolved); err != nil {
				t.Errorf("renderTable: %v", err)
			}
			if err := renderJSON(&js, resolved); err != nil {
				t.Errorf("renderJSON: %v", err)
			}
		}()
	}
	wg.Wait()

	// Exercise CLI runWithResolver with a temp inventory file (--json, --only-stale, --authority) + --selftest.
	invPath := filepath.Join(t.TempDir(), "pins.json")
	rawInv, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invPath, rawInv, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := runWithResolver(context.Background(), []string{"--inventory", invPath, "--json", "--only-stale", "--authority", "github"}, &out, &errBuf, resolver); code != 0 {
		t.Fatalf("runWithResolver --json code=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("Run --selftest code=%d stderr=%s", code, errBuf.String())
	}

	// Cancellation mid-query returns cleanly without hanging.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	q := resolver.Query(cancelCtx, stalenessPin{Authority: "http", Name: "slow", Pinned: "1.0", Upstream: srv.URL + "/slow"})
	if q.Status != "unknown" && q.Status != "snapshot" {
		t.Fatalf("cancelled slow query status = %q, want unknown or snapshot", q.Status)
	}
}

func FuzzStalenessParsersAndBoundedBody(f *testing.F) {
	f.Add("https://github.com/bsikar/ra8-ci", "v1.2.3", "1.2.0", "ra8-ci", []byte("body"))
	f.Add("https://pypi.org/project/ruff/", "go1.26.1", "1.26.1", "go", bytes.Repeat([]byte("x"), 128))
	f.Add("not-a-url", "", "", "", []byte{})

	f.Fuzz(func(t *testing.T, u, tag, pinned, name string, body []byte) {
		_, _, _ = parseGitHubRepo(u)
		_ = normalizeVersion(tag, pinned, name)
		_ = pypiPackage(u, name)
		got, err := readBoundedBody(bytes.NewReader(body), 64)
		if len(body) <= 64 && (err != nil || !bytes.Equal(got, body)) {
			t.Fatalf("readBoundedBody(%d) = (%d, %v)", len(body), len(got), err)
		}
		if len(body) > 64 && err == nil {
			t.Fatalf("readBoundedBody(%d) must fail when exceeding limit 64", len(body))
		}
	})
}
