// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/agent"
	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func TestCLICheckRunReconcileHelpersAndAgentExitRaceW28(t *testing.T) {
	sha := strings.Repeat("a", 40)
	planA := plannedCheckRun{
		Task:    "zig-abi",
		Run:     github.TaskCheckRun{Name: "ra8-ci / zig-abi", HeadSHA: sha, Status: "completed", Conclusion: "success"},
		Summary: "passed",
	}
	planB := plannedCheckRun{
		Task:    "hil-smoke",
		Run:     github.TaskCheckRun{Name: "ra8-ci / hil-smoke", HeadSHA: sha, Status: "completed", Conclusion: "success"},
		Summary: "passed",
	}

	// checkPlanNamesEachRunOnce
	if err := checkPlanNamesEachRunOnce([]plannedCheckRun{planA, planB}); err != nil {
		t.Fatalf("valid checkPlanNamesEachRunOnce = %v", err)
	}
	if err := checkPlanNamesEachRunOnce([]plannedCheckRun{planA, planA}); err == nil {
		t.Fatal("duplicate task should fail")
	}
	dupName := planB
	dupName.Run.Name = planA.Run.Name
	if err := checkPlanNamesEachRunOnce([]plannedCheckRun{planA, dupName}); err == nil {
		t.Fatal("two tasks sharing check-run name should fail")
	}

	// checkListingNamesEachRunOnce & checkListedRunsAreStated
	goodListing := github.PublishedCheckRuns{
		HeadSHA: sha,
		Runs: []github.PublishedCheckRun{
			{ID: 10, Name: "ra8-ci / zig-abi", Status: "completed", Conclusion: "success", ExternalID: "ra8ci:v1:shadow:zig-abi:" + sha},
		},
	}
	if err := checkListingNamesEachRunOnce(goodListing); err != nil {
		t.Fatalf("valid listing = %v", err)
	}
	if err := checkListedRunsAreStated(goodListing); err != nil {
		t.Fatalf("stated listing = %v", err)
	}
	for i, bad := range []github.PublishedCheckRuns{
		{HeadSHA: sha, Runs: []github.PublishedCheckRun{{ID: 0, Name: "n", Status: "completed"}}},
		{HeadSHA: sha, Runs: []github.PublishedCheckRun{{ID: 1, Name: " ", Status: "completed"}}},
		{HeadSHA: sha, Runs: []github.PublishedCheckRun{{ID: 1, Name: "a", Status: "completed"}, {ID: 1, Name: "b", Status: "completed"}}},
	} {
		if err := checkListingNamesEachRunOnce(bad); err == nil {
			t.Errorf("bad listing[%d] accepted", i)
		}
	}
	if err := checkListedRunsAreStated(github.PublishedCheckRuns{HeadSHA: sha, Runs: []github.PublishedCheckRun{{ID: 1, Name: "a", Status: ""}}}); err == nil {
		t.Fatal("blank status listing should fail")
	}

	// reconcileCheckRunPlan, describePublishedRuns, publishedState
	reconciled, err := reconcileCheckRunPlan([]plannedCheckRun{planA}, github.PublishedCheckRuns{HeadSHA: sha})
	if err != nil || len(reconciled) != 1 {
		t.Fatalf("reconcileCheckRunPlan empty = (%+v, %v)", reconciled, err)
	}
	if _, err := reconcileCheckRunPlan([]plannedCheckRun{planA}, goodListing); err == nil {
		t.Fatal("expected foreign check-run conflict in reconcileCheckRunPlan")
	}
	if desc := describePublishedRuns(goodListing.Runs); !strings.Contains(desc, "#10") {
		t.Fatalf("describePublishedRuns = %q", desc)
	}
	if publishedState(github.PublishedCheckRun{Status: "in_progress"}) != "in_progress" ||
		publishedState(github.PublishedCheckRun{Status: "completed", Conclusion: "success"}) != "success" {
		t.Fatal("unexpected publishedState")
	}

	// reservationExitStatus across all outcomes
	var stderr bytes.Buffer
	if code := reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: false}, nil, &stderr); code != exitAgentClaimRefused {
		t.Fatalf("unaccepted receipt exit = %d", code)
	}
	if code := reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: true}, errors.New("net err"), &stderr); code != exitAgentClaimRefused {
		t.Fatalf("err receipt exit = %d", code)
	}
	if code := reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: true, Outcome: "succeeded"}, nil, &stderr); code != exitAgentSucceeded {
		t.Fatalf("succeeded exit = %d", code)
	}
	if code := reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: true, Outcome: "timed_out"}, nil, &stderr); code != exitAgentTimedOut {
		t.Fatalf("timed_out exit = %d", code)
	}
	if code := reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: true, Outcome: "cancelled"}, nil, &stderr); code != exitAgentCancelled {
		t.Fatalf("cancelled exit = %d", code)
	}
	if code := reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: true, Outcome: "failed", EvidenceComplete: false, TaskName: "t"}, nil, &stderr); code != exitAgentClaimRefused {
		t.Fatalf("incomplete failed exit = %d", code)
	}
	if code := reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: true, Outcome: "failed", EvidenceComplete: true, TaskName: "t", ExitCode: 2}, nil, &stderr); code != exitAgentTaskFailed {
		t.Fatalf("complete failed exit = %d", code)
	}

	// cli.go helpers
	if _, ok := topLevelCommandNamed("deps"); !ok {
		t.Fatal("topLevelCommandNamed(deps) = false")
	}
	if _, ok := topLevelCommandNamed("does-not-exist"); ok {
		t.Fatal("topLevelCommandNamed(missing) = true")
	}
	if reportError(nil) != 0 || reportError(errors.New("x")) != 1 || usageError("bad") != 2 {
		t.Fatal("unexpected reportError/usageError exit codes")
	}
	t.Setenv("RA8_CI_MIGRATION_DATABASE_URL", "")
	_ = os.Unsetenv("RA8_CI_MIGRATION_DATABASE_URL")
	if err := migrate(context.Background()); err == nil {
		t.Fatal("expected missing DSN migrate error")
	}
	if err := report(context.Background(), []string{"--bad-flag"}); err == nil {
		t.Fatal("expected report bad-flag error")
	}
	if code := agentCommand(context.Background(), []string{"--bad-flag"}); code == 0 {
		t.Fatal("agentCommand bad-flag should fail")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = reconcileCheckRunPlan([]plannedCheckRun{planA}, goodListing)
			var b bytes.Buffer
			_ = reservationExitStatus(agent.ReservationOutcome{ReceiptAccepted: true, Outcome: "succeeded"}, nil, &b)
		}()
	}
	wg.Wait()
}

func TestCLICachePutGetMetricsAndMintTokenLiveServerW28(t *testing.T) {
	dir := t.TempDir()
	keyBytes := bytes.Repeat([]byte{0x5a}, 32)
	keyFile := filepath.Join(dir, "cache.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(keyBytes)+"\n"), 0o600); err != nil {
		t.Fatalf("write cache.key: %v", err)
	}

	// Mint token via CLI command
	if err := cacheMintTokenCommand([]string{"--key-file", keyFile, "--repo", "bsikar/ra8-ci", "--scope", cache.ScopeReadWrite, "--ttl", "1h"}); err != nil {
		t.Fatalf("cacheMintTokenCommand = %v", err)
	}

	// Start real in-process cache HTTP server
	st, err := cache.NewStore(context.Background(), cache.Config{
		Backend:        "local",
		RootDir:        filepath.Join(dir, "store"),
		MaxTotalBytes:  10 << 20,
		MaxObjectBytes: 1 << 20,
		TTL:            time.Hour,
	})
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}
	h, err := cache.NewHandler(cache.ServerConfig{
		Store:            st,
		AuthKey:          keyBytes,
		AllowUnauthLocal: true,
	})
	if err != nil {
		t.Fatalf("cache.NewHandler: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	tok, err := cache.SignToken(keyBytes, cache.TokenClaims{
		Version:       1,
		ReservationID: "test-w28",
		Repository:    "bsikar/ra8-ci",
		Scope:         cache.ScopeReadWrite,
		ExpiresAt:     time.Now().UTC().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}

	srcFile := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(srcFile, []byte("hello-cache-w28"), 0o600); err != nil {
		t.Fatalf("write blob.bin: %v", err)
	}
	digest, err := sha256FileDigest(srcFile)
	if err != nil || len(digest) != 64 {
		t.Fatalf("sha256FileDigest = (%q, %v)", digest, err)
	}

	ctx := context.Background()
	if err := cachePutCommand(ctx, []string{"--url", srv.URL, "--token", tok, "--repo", "bsikar/ra8-ci", "--file", srcFile, "--key", "blob-w28"}); err != nil {
		t.Fatalf("cachePutCommand = %v", err)
	}
	dstFile := filepath.Join(dir, "out.bin")
	if err := cacheGetCommand(ctx, []string{"--url", srv.URL, "--token", tok, "--repo", "bsikar/ra8-ci", "--sha256", digest, "--out", dstFile}); err != nil {
		t.Fatalf("cacheGetCommand = %v", err)
	}
	dstKeyFile := filepath.Join(dir, "out-key.bin")
	if err := cacheGetCommand(ctx, []string{"--url", srv.URL, "--token", tok, "--repo", "bsikar/ra8-ci", "--key", "blob-w28", "--out", dstKeyFile}); err != nil {
		t.Fatalf("cacheGetCommand by key = %v", err)
	}
	gotBytes, err := os.ReadFile(dstFile)
	if err != nil || string(gotBytes) != "hello-cache-w28" {
		t.Fatalf("cacheGetCommand output = (%q, %v)", string(gotBytes), err)
	}
	metricsTok, err := cache.SignToken(keyBytes, cache.TokenClaims{
		Version:       1,
		ReservationID: "test-w28",
		Repository:    "*",
		Scope:         "metrics",
		ExpiresAt:     time.Now().UTC().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken metrics: %v", err)
	}
	if err := cacheMetricsCommand(ctx, []string{"--url", srv.URL, "--token", metricsTok}); err != nil {
		t.Fatalf("cacheMetricsCommand = %v", err)
	}

	// Env helpers
	t.Setenv("RA8_CI_TEST_INT_W28", "42")
	if got := envInt64("TEST_INT_W28", 7); got != 42 {
		t.Fatalf("envInt64 valid = %d", got)
	}
	t.Setenv("RA8_CI_TEST_INT_W28", "-5")
	if got := envInt64("TEST_INT_W28", 7); got != 7 {
		t.Fatalf("envInt64 negative = %d", got)
	}
	t.Setenv("RA8_CI_TEST_BOOL_W28", "true")
	if !envBool("TEST_BOOL_W28") {
		t.Fatal("envBool(true) = false")
	}
	t.Setenv("RA8_CI_TEST_BOOL_W28", "0")
	if envBool("TEST_BOOL_W28") {
		t.Fatal("envBool(0) = true")
	}
	if defaultZigCacheDir() == "" {
		t.Fatal("defaultZigCacheDir returned empty")
	}
}

func FuzzCLICheckRunListingAndEnvHelpersW28(f *testing.F) {
	f.Add(int64(1), "ra8-ci / zig-abi", "completed", "success")
	f.Add(int64(0), "", "", "")
	f.Add(int64(5), "job", "in_progress", "")

	sha := strings.Repeat("a", 40)
	f.Fuzz(func(t *testing.T, id int64, name, status, conclusion string) {
		listing := github.PublishedCheckRuns{
			HeadSHA: sha,
			Runs:    []github.PublishedCheckRun{{ID: id, Name: name, Status: status, Conclusion: conclusion}},
		}
		_ = checkListingNamesEachRunOnce(listing)
		_ = checkListedRunsAreStated(listing)
		_ = describePublishedRuns(listing.Runs)
		_ = publishedState(listing.Runs[0])
	})
}
