// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package runnerclock

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRunSelftestAndFlagValidation(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), []string{"--selftest"}, &stdout, &stderr); code != 0 {
		t.Fatalf("--selftest exit = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "7/7 cases as documented.") {
		t.Fatalf("unexpected selftest output: %q", stdout.String())
	}

	badCases := [][]string{
		{"--selftest", "--ci-scan"},
		{"--selftest", "--runs", "10"},
		{"--ci-scan", "--repo", "bsikar/ra8-ci"},
		{"--ci-scan", "--runs", "10"},
		{"--ci-scan", "--hours", "4"},
		{"--runs", "0", "--repo", "bsikar/ra8-ci"},
		{"--hours", "-1", "--repo", "bsikar/ra8-ci"},
		{"--repo", "../escape"},
		{"positional"},
	}
	for _, args := range badCases {
		stdout.Reset()
		stderr.Reset()
		if code := Run(context.Background(), args, &stdout, &stderr); code != 2 {
			t.Errorf("Run(%v) exit = %d, want 2 (stderr=%q)", args, code, stderr.String())
		}
	}
}

func TestCIRunLimitParsing(t *testing.T) {
	got, err := ciRunLimit("")
	if err != nil || got != ciRuns {
		t.Fatalf("ciRunLimit(\"\") = (%d, %v), want (%d, nil)", got, err, ciRuns)
	}
	got, err = ciRunLimit("25")
	if err != nil || got != 25 {
		t.Fatalf("ciRunLimit(\"25\") = (%d, %v), want (25, nil)", got, err)
	}
	for _, bad := range []string{"0", "-5", "abc"} {
		if _, err := ciRunLimit(bad); err == nil {
			t.Errorf("ciRunLimit(%q) expected error", bad)
		}
	}
}

func TestStepsInRunnerOrderAndClockChecks(t *testing.T) {
	// Out-of-order JSON steps with valid 1..N numbers must be ordered by Number before overlap checks.
	outOfOrderClean := job{
		Steps: []step{
			{Number: 2, Name: "build", StartedAt: "2026-07-28T06:00:10Z", CompletedAt: "2026-07-28T06:01:00Z"},
			{Number: 1, Name: "checkout", StartedAt: "2026-07-28T06:00:00Z", CompletedAt: "2026-07-28T06:00:10Z"},
		},
	}
	if findings := scanJob(outOfOrderClean); len(findings) != 0 {
		t.Fatalf("clean out-of-order steps produced findings: %+v", findings)
	}

	// Step beginning more than 5s before run dispatch is flagged once per job.
	runDispatched := time.Date(2026, 7, 28, 6, 10, 0, 0, time.UTC)
	earlyJob := job{
		Steps: []step{
			{Number: 1, Name: "setup", StartedAt: "2026-07-28T06:08:00Z", CompletedAt: "2026-07-28T06:08:10Z"},
			{Number: 2, Name: "build", StartedAt: "2026-07-28T06:08:10Z", CompletedAt: "2026-07-28T06:09:00Z"},
		},
	}
	if findings := jobBeganWithinItsRun(earlyJob, runDispatched, true); len(findings) != 1 || findings[0].kind != "began-before-the-run-that-dispatched-it" {
		t.Fatalf("jobBeganWithinItsRun findings = %+v, want 1 finding", findings)
	}

	// Step stamped more than 2m ahead of scan host time is flagged once per job.
	scanAt := time.Date(2026, 7, 28, 6, 0, 0, 0, time.UTC)
	futureJob := job{
		Steps: []step{
			{Number: 1, Name: "setup", StartedAt: "2026-07-28T06:10:00Z", CompletedAt: "2026-07-28T06:10:05Z"},
		},
	}
	if findings := stampedAheadOfTheScan(futureJob, scanAt); len(findings) != 1 || findings[0].kind != "stamped-after-the-scan-that-read-it" {
		t.Fatalf("stampedAheadOfTheScan findings = %+v, want 1 finding", findings)
	}
}

func TestScanAgainstMockActionsAPI(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/bsikar/ra8-ci/actions/runs":
			_ = json.NewEncoder(w).Encode(runList{
				Runs: []run{{
					ID:         42,
					Name:       "CI",
					RunStarted: "2026-07-28T06:00:00Z",
				}},
			})
		case "/repos/bsikar/ra8-ci/actions/runs/42/jobs":
			_ = json.NewEncoder(w).Encode(jobList{
				Jobs: []job{{
					Name:       "win-build",
					RunnerName: "win-ci-3",
					Steps: []step{
						{Number: 1, Name: "Set up job", StartedAt: "2026-07-28T06:38:16Z", CompletedAt: "2026-07-28T06:38:18Z"},
						{Number: 2, Name: "checkout", StartedAt: "2026-07-28T06:38:18Z", CompletedAt: "2026-07-28T06:34:12Z"},
					},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	api, err := newActionsAPIAt(srv.URL, "test-token", srv.Client())
	if err != nil {
		t.Fatalf("newActionsAPIAt: %v", err)
	}
	var out bytes.Buffer
	code, err := scan(context.Background(), api, "bsikar/ra8-ci", 10, nil, &out)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	if code != 1 {
		t.Fatalf("scan exit = %d, want 1 on skewed runner (out=%q)", code, out.String())
	}
	if !strings.Contains(out.String(), "SKEW  runner=win-ci-3") || !strings.Contains(out.String(), "finished-before-it-started") {
		t.Fatalf("unexpected scan report:\n%s", out.String())
	}
}
