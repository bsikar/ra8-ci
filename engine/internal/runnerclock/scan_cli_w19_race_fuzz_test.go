// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package runnerclock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestW19RunCLIFlagsTokenAndAPIValidation(t *testing.T) {
	var out, errBuf bytes.Buffer

	if code := Run(nil, nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"--unknown"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown flag expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"extra-positional"}, &out, &errBuf); code != 2 {
		t.Fatalf("positional arg expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"--selftest", "--ci-scan"}, &out, &errBuf); code != 2 {
		t.Fatalf("--selftest --ci-scan expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"--selftest", "--repo", "acme/fw"}, &out, &errBuf); code != 2 {
		t.Fatalf("--selftest --repo expected 2, got %d", code)
	}
	out.Reset()
	if code := Run(context.Background(), []string{"--selftest"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "cases as documented") {
		t.Fatalf("--selftest expected 0, got %d (%q)", code, out.String())
	}
	if code := Run(context.Background(), []string{"--ci-scan", "--runs", "10"}, &out, &errBuf); code != 2 {
		t.Fatalf("--ci-scan --runs expected 2, got %d", code)
	}
	t.Setenv("RA8_CLOCK_SCAN_RUNS", "not-an-int")
	if code := Run(context.Background(), []string{"--ci-scan"}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid RA8_CLOCK_SCAN_RUNS expected 2, got %d", code)
	}
	t.Setenv("RA8_CLOCK_SCAN_RUNS", "")
	if code := Run(context.Background(), []string{"--runs", "0", "--repo", "acme/fw"}, &out, &errBuf); code != 2 {
		t.Fatalf("--runs 0 expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"--hours", "-1", "--repo", "acme/fw"}, &out, &errBuf); code != 2 {
		t.Fatalf("--hours -1 expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"--repo", "../bad"}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid --repo expected 2, got %d", code)
	}

	// validRepo & ciRunLimit
	if !validRepo("acme/ra8-ci") || validRepo("../bad") || validRepo("acme/..") || validRepo("noslash") {
		t.Fatal("validRepo contract failed")
	}
	if lim, err := ciRunLimit(""); err != nil || lim != ciRuns {
		t.Fatalf("ciRunLimit empty = %d, %v", lim, err)
	}
	if lim, err := ciRunLimit("25"); err != nil || lim != 25 {
		t.Fatalf("ciRunLimit 25 = %d, %v", lim, err)
	}
	if _, err := ciRunLimit("0"); err == nil {
		t.Fatal("ciRunLimit 0 should fail")
	}

	// loadTokenWith precedence & fallbacks
	envFn := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if tok, err := loadTokenWith(context.Background(), envFn(map[string]string{"GH_TOKEN": " tok1 ", "GITHUB_TOKEN": "tok2"}), nil); err != nil || tok != "tok1" {
		t.Fatalf("GH_TOKEN precedence: %q, %v", tok, err)
	}
	if tok, err := loadTokenWith(context.Background(), envFn(map[string]string{"GITHUB_TOKEN": "tok2"}), nil); err != nil || tok != "tok2" {
		t.Fatalf("GITHUB_TOKEN fallback: %q, %v", tok, err)
	}
	if tok, err := loadTokenWith(context.Background(), envFn(map[string]string{}), func(context.Context) (string, error) { return " cli-tok\n", nil }); err != nil || tok != "cli-tok" {
		t.Fatalf("CLI token fallback: %q, %v", tok, err)
	}
	if _, err := loadTokenWith(context.Background(), envFn(map[string]string{}), nil); err == nil {
		t.Fatal("nil cliToken with empty env should fail")
	}
	if _, err := loadTokenWith(context.Background(), envFn(map[string]string{}), func(context.Context) (string, error) { return "", errors.New("no gh") }); err == nil {
		t.Fatal("failed cliToken should fail")
	}

	// newActionsAPI & newActionsAPIAt validation + redirect guard
	if _, err := newActionsAPI("valid-token"); err != nil {
		t.Fatalf("newActionsAPI valid: %v", err)
	}
	if _, err := newActionsAPI("bad token"); err == nil {
		t.Fatal("whitespace token should fail")
	}
	if _, err := newActionsAPIAt("http://api.github.com", "tok", nil); err == nil {
		t.Fatal("http origin should fail")
	}
	if _, err := newActionsAPIAt("https://api.github.com?q=1", "tok", nil); err == nil {
		t.Fatal("query in baseURL should fail")
	}

	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross":
			http.Redirect(w, r, "https://other.example/x", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/badjson":
			_, _ = w.Write([]byte("{not-json"))
		case "/err500":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer redirSrv.Close()

	api, err := newActionsAPIAt(redirSrv.URL, "tok", redirSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	var nilAPI *actionsAPI
	if err := nilAPI.get(context.Background(), "repos/a/b", nil, &runList{}); err == nil {
		t.Fatal("nil api.get should fail")
	}
	for _, badPath := range []string{"a?b", "a#b", "a/../b", "a//b", ""} {
		if err := api.get(context.Background(), badPath, nil, &runList{}); err == nil {
			t.Fatalf("badPath %q should fail api.get", badPath)
		}
	}
	if err := api.get(context.Background(), "cross", nil, &runList{}); err == nil || !strings.Contains(err.Error(), "cross-origin") {
		t.Fatalf("cross-origin redirect expected refusal, got %v", err)
	}
	if err := api.get(context.Background(), "loop", nil, &runList{}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("redirect loop expected refusal, got %v", err)
	}
	if err := api.get(context.Background(), "badjson", nil, &runList{}); err == nil {
		t.Fatal("bad JSON should fail api.get")
	}
	if err := api.get(context.Background(), "err500", nil, &runList{}); err == nil {
		t.Fatal("HTTP 500 should fail api.get")
	}
}

func TestW19ScanPagingSkewFindingsAndConcurrency(t *testing.T) {
	now := time.Now().UTC()
	var mode atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/repos/acme/fw/actions/runs":
			switch mode.Load() {
			case 0: // Clean run + old run filtered out by --hours
				_ = json.NewEncoder(w).Encode(runList{Runs: []run{
					{ID: 101, Name: "CI", RunStarted: now.Add(-10 * time.Minute).Format(time.RFC3339)},
					{ID: 102, Name: "Old", CreatedAt: now.Add(-48 * time.Hour).Format(time.RFC3339)},
				}})
			case 1: // Skew findings covering all 4 rules + empty runner/job/workflow names
				_ = json.NewEncoder(w).Encode(runList{Runs: []run{
					{ID: 201, Name: "", CreatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
				}})
			case 2: // Zero steps
				_ = json.NewEncoder(w).Encode(runList{Runs: []run{
					{ID: 301, Name: "Empty", RunStarted: now.Add(-5 * time.Minute).Format(time.RFC3339)},
				}})
			case 3: // Invalid workflow ID <= 0
				_ = json.NewEncoder(w).Encode(runList{Runs: []run{{ID: 0, Name: "BadID"}}})
			case 4: // Multi-page jobs (100 on page 1, 2 on page 2)
				_ = json.NewEncoder(w).Encode(runList{Runs: []run{
					{ID: 401, Name: "Matrix", RunStarted: now.Add(-15 * time.Minute).Format(time.RFC3339)},
				}})
			}
		case r.URL.Path == "/repos/acme/fw/actions/runs/101/jobs":
			_ = json.NewEncoder(w).Encode(jobList{Jobs: []job{
				{
					Name: "build", RunnerName: "lin-1",
					Steps: []step{
						// Out-of-order JSON numbered 2 then 1 to exercise stepsInRunnerOrder
						{Name: "test", Number: 2, StartedAt: now.Add(-8 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-7 * time.Minute).Format(time.RFC3339)},
						{Name: "build", Number: 1, StartedAt: now.Add(-9 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-8 * time.Minute).Format(time.RFC3339)},
					},
				},
			}})
		case r.URL.Path == "/repos/acme/fw/actions/runs/201/jobs":
			_ = json.NewEncoder(w).Encode(jobList{Jobs: []job{
				{
					Name: "", RunnerName: "",
					Steps: []step{
						// Began before run dispatched (20m ago vs 10m ago)
						{Name: "", Number: 1, StartedAt: now.Add(-20 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-19 * time.Minute).Format(time.RFC3339)},
						// Finished before started
						{Name: "compile", Number: 2, StartedAt: now.Add(-5 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-6 * time.Minute).Format(time.RFC3339)},
						// Started before previous finished & stamped in the future ahead of the scan
						{Name: "upload", Number: 3, StartedAt: now.Add(-7 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(10 * time.Minute).Format(time.RFC3339)},
					},
				},
				{
					Name: "job-b", RunnerName: "runner-b",
					Steps: []step{
						{Name: "step-x", Number: 1, StartedAt: now.Add(-5 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-7 * time.Minute).Format(time.RFC3339)},
					},
				},
			}})
		case r.URL.Path == "/repos/acme/fw/actions/runs/301/jobs":
			_ = json.NewEncoder(w).Encode(jobList{Jobs: []job{{Name: "empty-job", RunnerName: "r1"}}})
		case r.URL.Path == "/repos/acme/fw/actions/runs/401/jobs":
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page == 1 {
				jobs := make([]job, maxJobPage)
				for i := range jobs {
					jobs[i] = job{
						Name: "m-" + strconv.Itoa(i), RunnerName: "lin-m",
						Steps: []step{{Name: "s", Number: 1, StartedAt: now.Add(-5 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-4 * time.Minute).Format(time.RFC3339)}},
					}
				}
				_ = json.NewEncoder(w).Encode(jobList{Jobs: jobs})
			} else {
				_ = json.NewEncoder(w).Encode(jobList{Jobs: []job{
					{Name: "m-100", RunnerName: "lin-m", Steps: []step{{Name: "s", Number: 1, StartedAt: now.Add(-5 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-4 * time.Minute).Format(time.RFC3339)}}},
					{Name: "m-101", RunnerName: "lin-m", Steps: []step{{Name: "s", Number: 1, StartedAt: now.Add(-5 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-4 * time.Minute).Format(time.RFC3339)}}},
				}})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	api, err := newActionsAPIAt(srv.URL, "tok", srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	// Limit > maxScanRuns rejected
	if _, err := runs(context.Background(), api, "acme/fw", maxScanRuns+1, nil); err == nil {
		t.Fatal("limit > maxScanRuns should fail")
	}

	// Mode 0: clean scan with --hours 24 filters out run 102
	hours := 24
	var out bytes.Buffer
	code, err := scan(context.Background(), api, "acme/fw", 10, &hours, &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "1 completed runs, 1 jobs, 2 steps") || !strings.Contains(out.String(), "time-ordered") {
		t.Fatalf("clean scan = code:%d err:%v out:%q", code, err, out.String())
	}

	// Mode 1: all 4 skew kinds + default runner/job/workflow formatting + per-runner summary
	mode.Store(1)
	out.Reset()
	code, err = scan(context.Background(), api, "acme/fw", 10, nil, &out)
	if err != nil || code != 1 {
		t.Fatalf("skew scan = code:%d err:%v", code, err)
	}
	for _, want := range []string{
		"(unknown runner)",
		"began-before-the-run-that-dispatched-it",
		"finished-before-it-started",
		"started-before-the-previous-step-finished",
		"stamped-after-the-scan-that-read-it",
		"per runner:",
		"FAIL:",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("skew report missing %q:\n%s", want, out.String())
		}
	}

	// Mode 2: zero steps error
	mode.Store(2)
	if code, err := scan(context.Background(), api, "acme/fw", 10, nil, &out); err == nil || code != 2 {
		t.Fatalf("zero steps expected code 2 + err, got %d, %v", code, err)
	}

	// Mode 3: invalid run ID <= 0
	mode.Store(3)
	if code, err := scan(context.Background(), api, "acme/fw", 10, nil, &out); err == nil || code != 2 {
		t.Fatalf("invalid run ID expected code 2 + err, got %d, %v", code, err)
	}

	// Mode 4: multi-page runJobs (102 jobs across 2 pages) + concurrent -race scans
	mode.Store(4)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var buf bytes.Buffer
			c, sErr := scan(context.Background(), api, "acme/fw", 5, nil, &buf)
			if sErr != nil || c != 0 || !strings.Contains(buf.String(), "102 jobs, 102 steps") {
				t.Errorf("concurrent matrix scan[%d]: code=%d err=%v out=%q", idx, c, sErr, buf.String())
			}
		}(i)
	}
	wg.Wait()

	// Helper edge checks: lastStampOf, stepsInRunnerOrder duplicate number
	t1 := now.Add(-2 * time.Minute).Format(time.RFC3339)
	t2 := now.Add(-time.Minute).Format(time.RFC3339)
	if _, ok := lastStampOf(step{}); ok {
		t.Fatal("empty step should have no lastStampOf")
	}
	if ts, ok := lastStampOf(step{StartedAt: t2, CompletedAt: t1}); !ok || ts.Format(time.RFC3339) != t2 {
		t.Fatalf("lastStampOf inverted = %v, %v", ts, ok)
	}
	if ts, ok := lastStampOf(step{CompletedAt: t2}); !ok || ts.Format(time.RFC3339) != t2 {
		t.Fatalf("lastStampOf end-only = %v, %v", ts, ok)
	}
	if ts, ok := lastStampOf(step{StartedAt: t1}); !ok || ts.Format(time.RFC3339) != t1 {
		t.Fatalf("lastStampOf start-only = %v, %v", ts, ok)
	}
	dupSteps := []step{{Name: "b", Number: 1}, {Name: "a", Number: 1}}
	gotSteps := stepsInRunnerOrder(dupSteps)
	if gotSteps[0].Name != "b" || gotSteps[1].Name != "a" {
		t.Fatalf("duplicate step numbers must preserve input order: %+v", gotSteps)
	}
	if stampedAheadOfTheScan(job{Steps: dupSteps}, time.Time{}) != nil {
		t.Fatal("zero scan clock should return nil findings")
	}
	_ = url.Values{}
}

func FuzzRunnerClockScanAndOrderingW19(f *testing.F) {
	f.Add("acme/ra8-ci", "40", "2026-06-01T12:00:00Z", "2026-06-01T12:01:00Z", 2, 1, "step-a")
	f.Add("../bad", "-5", "not-a-time", "2026-06-01T11:00:00Z", 0, 0, "")
	f.Add("o/r", "100", "2026-06-01T13:00:00Z", "2026-06-01T12:30:00Z", 1, 2, "step-b")

	baseNow := time.Date(2026, 6, 1, 12, 5, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, repo, runsRaw, ts1, ts2 string, n1, n2 int, name string) {
		_ = validRepo(repo)
		_, _ = ciRunLimit(runsRaw)
		_, _ = parseTimestamp(ts1)
		j := job{
			Name:       name,
			RunnerName: repo,
			Steps: []step{
				{Name: name, Number: n1, StartedAt: ts1, CompletedAt: ts2},
				{Name: name + "-2", Number: n2, StartedAt: ts2, CompletedAt: ts1},
			},
		}
		ordered := stepsInRunnerOrder(j.Steps)
		if len(ordered) != len(j.Steps) {
			t.Fatalf("stepsInRunnerOrder changed length: %d != %d", len(ordered), len(j.Steps))
		}
		_ = scanJob(j)
		_ = jobBeganWithinItsRun(j, baseNow, true)
		_ = stampedAheadOfTheScan(j, baseNow)
		_, _ = lastStampOf(j.Steps[0])
	})
}
