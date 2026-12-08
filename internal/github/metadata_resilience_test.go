// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/actions/scaleset"
)

func TestAppHTTPClientDefaultTimeout(t *testing.T) {
	client := appHTTPClient(nil)
	if client.Timeout != 30*time.Second {
		t.Fatalf("appHTTPClient(nil).Timeout = %v, want 30s", client.Timeout)
	}
}

func TestResolveRetriesTransient502(t *testing.T) {
	const sha = "6867872491a11150b69b96d310b4ea173fba232e"

	t.Run("workflow run 502 then 200", func(t *testing.T) {
		var runCalls, jobCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case "/repos/example/firmware/actions/runs/42":
				if runCalls.Add(1) == 1 {
					http.Error(w, "bad gateway", http.StatusBadGateway)
					return
				}
				fmt.Fprintf(w, `{"id":42,"run_attempt":1,"head_sha":%q,"head_branch":"main",
					"path":".github/workflows/verify.yml","event":"push",
					"repository":{"id":19,"full_name":"example/firmware"}}`, sha)
			case "/repos/example/firmware/actions/runs/42/attempts/1/jobs":
				jobCalls.Add(1)
				fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":24,"run_id":42,"name":"verify","head_sha":%q,"head_branch":"main"}]}`, sha)
			default:
				http.NotFound(w, req)
			}
		}))
		defer server.Close()

		apiURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		resolver := MetadataResolver{
			config: MetadataConfig{Owner: "example", Repository: "firmware"},
			apiURL: apiURL,
			client: server.Client(),
			tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
		}

		meta, err := resolver.Resolve(context.Background(), Job{
			Owner:         "example",
			Repository:    "firmware",
			WorkflowRunID: 42,
			JobID:         "job-1",
			WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
			DisplayName:   "verify",
			EventName:     "push",
		})
		if err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if meta.ActionsJobID != 24 || meta.CommitSHA != sha || meta.WorkflowAttempt != 1 {
			t.Fatalf("Resolve() = %+v, unexpected metadata", meta)
		}
		if got := runCalls.Load(); got != 2 {
			t.Fatalf("runCalls = %d, want 2", got)
		}
		if got := jobCalls.Load(); got != 1 {
			t.Fatalf("jobCalls = %d, want 1", got)
		}
	})

	t.Run("workflow jobs 502 then 200", func(t *testing.T) {
		var runCalls, jobCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case "/repos/example/firmware/actions/runs/42":
				runCalls.Add(1)
				fmt.Fprintf(w, `{"id":42,"run_attempt":1,"head_sha":%q,"head_branch":"main",
					"path":".github/workflows/verify.yml","event":"push",
					"repository":{"id":19,"full_name":"example/firmware"}}`, sha)
			case "/repos/example/firmware/actions/runs/42/attempts/1/jobs":
				if jobCalls.Add(1) == 1 {
					http.Error(w, "bad gateway", http.StatusBadGateway)
					return
				}
				fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":24,"run_id":42,"name":"verify","head_sha":%q,"head_branch":"main"}]}`, sha)
			default:
				http.NotFound(w, req)
			}
		}))
		defer server.Close()

		apiURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		resolver := MetadataResolver{
			config: MetadataConfig{Owner: "example", Repository: "firmware"},
			apiURL: apiURL,
			client: server.Client(),
			tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
		}

		meta, err := resolver.Resolve(context.Background(), Job{
			Owner:         "example",
			Repository:    "firmware",
			WorkflowRunID: 42,
			JobID:         "job-1",
			WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
			DisplayName:   "verify",
			EventName:     "push",
		})
		if err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if meta.ActionsJobID != 24 {
			t.Fatalf("Resolve().ActionsJobID = %d, want 24", meta.ActionsJobID)
		}
		if got := runCalls.Load(); got != 1 {
			t.Fatalf("runCalls = %d, want 1", got)
		}
		if got := jobCalls.Load(); got != 2 {
			t.Fatalf("jobCalls = %d, want 2", got)
		}
	})

	t.Run("non-retryable 404 does not retry", func(t *testing.T) {
		var runCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			runCalls.Add(1)
			http.NotFound(w, req)
		}))
		defer server.Close()

		apiURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		resolver := MetadataResolver{
			config: MetadataConfig{Owner: "example", Repository: "firmware"},
			apiURL: apiURL,
			client: server.Client(),
			tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
		}

		_, err = resolver.Resolve(context.Background(), Job{
			Owner:         "example",
			Repository:    "firmware",
			WorkflowRunID: 42,
			JobID:         "job-1",
			WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
			DisplayName:   "verify",
			EventName:     "push",
		})
		if err == nil {
			t.Fatal("Resolve() error = nil, want error")
		}
		if got := runCalls.Load(); got != 1 {
			t.Fatalf("runCalls = %d, want 1", got)
		}
	})

	t.Run("context canceled during backoff", func(t *testing.T) {
		var runCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			runCalls.Add(1)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		}))
		defer server.Close()

		apiURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		resolver := MetadataResolver{
			config: MetadataConfig{Owner: "example", Repository: "firmware"},
			apiURL: apiURL,
			client: server.Client(),
			tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err = resolver.Resolve(ctx, Job{
			Owner:         "example",
			Repository:    "firmware",
			WorkflowRunID: 42,
			JobID:         "job-1",
			WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
			DisplayName:   "verify",
			EventName:     "push",
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Resolve() error = %v, want context.DeadlineExceeded", err)
		}
		if got := runCalls.Load(); got != 1 {
			t.Fatalf("runCalls = %d, want 1", got)
		}
	})
}

func TestResolveCacheAvoidsSecondHTTPRequest(t *testing.T) {
	const sha = "6867872491a11150b69b96d310b4ea173fba232e"
	var totalCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		totalCalls.Add(1)
		switch req.URL.Path {
		case "/repos/example/firmware/actions/runs/42":
			fmt.Fprintf(w, `{"id":42,"run_attempt":2,"head_sha":%q,"head_branch":"topic",
				"path":".github/workflows/verify.yml","event":"pull_request",
				"repository":{"id":19,"full_name":"example/firmware"},"pull_requests":[{"number":8,
				"base":{"ref":"main","repo":{"id":19}},"head":{"ref":"topic","sha":%q,"repo":{"id":19}}}]}`, sha, sha)
		case "/repos/example/firmware/actions/runs/42/attempts/2/jobs":
			fmt.Fprintf(w, `{"total_count":2,"jobs":[
				{"id":24,"run_id":42,"name":"verify","head_sha":%q,"head_branch":"topic"},
				{"id":25,"run_id":42,"name":"lint","head_sha":%q,"head_branch":"topic"}
			]}`, sha, sha)
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()

	apiURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver := MetadataResolver{
		config: MetadataConfig{Owner: "example", Repository: "firmware"},
		apiURL: apiURL,
		client: server.Client(),
		tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
	}

	startedJob := Job{
		Kind:            scaleset.MessageType("JobStarted"),
		RunnerRequestID: 101,
		Owner:           "example",
		Repository:      "firmware",
		WorkflowRunID:   42,
		JobID:           "job-started-id",
		WorkflowRef:     "example/firmware/.github/workflows/verify.yml@refs/pull/8/merge",
		DisplayName:     "verify",
		EventName:       "pull_request",
	}
	first, err := resolver.Resolve(context.Background(), startedJob)
	if err != nil {
		t.Fatalf("first Resolve() error = %v", err)
	}
	if first.JobID != "job-started-id" || first.ActionsJobID != 24 || first.WorkflowAttempt != 2 ||
		first.CommitSHA != sha || first.Repository != "example/firmware" || first.BaseBranch != "main" {
		t.Fatalf("first Resolve() = %+v", first)
	}
	if got := totalCalls.Load(); got != 2 {
		t.Fatalf("HTTP calls after first Resolve = %d, want 2", got)
	}

	completedJob := startedJob
	completedJob.Kind = scaleset.MessageType("JobCompleted")
	completedJob.RunnerRequestID = 102
	completedJob.JobID = "job-completed-id"
	second, err := resolver.Resolve(context.Background(), completedJob)
	if err != nil {
		t.Fatalf("second Resolve() error = %v", err)
	}
	if second.JobID != "job-completed-id" || second.ActionsJobID != 24 || second.WorkflowAttempt != 2 ||
		second.CommitSHA != sha || second.Repository != "example/firmware" || second.BaseBranch != "main" ||
		second.WorkflowRunID != 42 {
		t.Fatalf("second Resolve() = %+v", second)
	}
	if got := totalCalls.Load(); got != 2 {
		t.Fatalf("HTTP calls after cached Resolve = %d, want 2", got)
	}

	otherJob := startedJob
	otherJob.JobID = "job-lint-id"
	otherJob.DisplayName = "lint"
	third, err := resolver.Resolve(context.Background(), otherJob)
	if err != nil {
		t.Fatalf("third Resolve() error = %v", err)
	}
	if third.ActionsJobID != 25 || third.JobID != "job-lint-id" {
		t.Fatalf("third Resolve() = %+v", third)
	}
	if got := totalCalls.Load(); got != 4 {
		t.Fatalf("HTTP calls after distinct DisplayName Resolve = %d, want 4", got)
	}
}

func TestMetadataCacheBounded512(t *testing.T) {
	var resolver MetadataResolver

	invalid := Job{
		WorkflowRunID: 9999,
		WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
		EventName:     "push",
		DisplayName:   "verify",
		JobID:         "invalid",
	}
	resolver.storeCachedMetadata(invalid, JobMetadata{ActionsJobID: 0})
	if _, ok := resolver.lookupCachedMetadata(invalid); ok {
		t.Fatal("expected ActionsJobID <= 0 not to be cached")
	}

	for i := 1; i <= maxMetadataCacheEntries+1; i++ {
		job := Job{
			WorkflowRunID: int64(i),
			WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
			EventName:     "push",
			DisplayName:   "verify",
			JobID:         fmt.Sprintf("job-%d", i),
		}
		resolver.storeCachedMetadata(job, JobMetadata{
			ActionsJobID:    int64(1000 + i),
			WorkflowAttempt: 1,
			CommitSHA:       "6867872491a11150b69b96d310b4ea173fba232e",
			WorkflowRunID:   int64(i),
			Repository:      "example/firmware",
			BaseBranch:      "main",
		})
	}

	if got := len(resolver.cache); got != maxMetadataCacheEntries {
		t.Fatalf("len(cache) = %d, want %d", got, maxMetadataCacheEntries)
	}

	evicted := Job{
		WorkflowRunID: 1,
		WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
		EventName:     "push",
		DisplayName:   "verify",
		JobID:         "check-1",
	}
	if _, ok := resolver.lookupCachedMetadata(evicted); ok {
		t.Fatal("expected oldest cache entry (run 1) to be evicted")
	}

	retained := evicted
	retained.WorkflowRunID = maxMetadataCacheEntries + 1
	retained.JobID = "check-513"
	got, ok := resolver.lookupCachedMetadata(retained)
	if !ok || got.ActionsJobID != int64(1000+maxMetadataCacheEntries+1) || got.JobID != "check-513" {
		t.Fatalf("lookupCachedMetadata(513) = %+v, %v", got, ok)
	}
}

func TestResolveRetriesMissingWorkflowJobBeforeSucceeding(t *testing.T) {
	const sha = "6867872491a11150b69b96d310b4ea173fba232e"
	var runCalls, jobCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/repos/example/firmware/actions/runs/42":
			runCalls.Add(1)
			fmt.Fprintf(w, `{"id":42,"run_attempt":1,"head_sha":%q,"head_branch":"main",
				"path":".github/workflows/verify.yml","event":"push",
				"repository":{"id":19,"full_name":"example/firmware"}}`, sha)
		case "/repos/example/firmware/actions/runs/42/attempts/1/jobs":
			if jobCalls.Add(1) < 3 {
				fmt.Fprint(w, `{"total_count":0,"jobs":[]}`)
				return
			}
			fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":24,"run_id":42,"name":"verify","head_sha":%q,"head_branch":"main"}]}`, sha)
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()

	apiURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var delays []time.Duration
	resolver := MetadataResolver{
		config: MetadataConfig{Owner: "example", Repository: "firmware"},
		apiURL: apiURL,
		client: server.Client(),
		tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
		sleep: func(_ context.Context, d time.Duration) error {
			delays = append(delays, d)
			return nil
		},
	}

	meta, err := resolver.Resolve(context.Background(), Job{
		Owner:         "example",
		Repository:    "firmware",
		WorkflowRunID: 42,
		JobID:         "job-1",
		WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
		DisplayName:   "verify",
		EventName:     "push",
	})
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if meta.ActionsJobID != 24 || meta.CommitSHA != sha {
		t.Fatalf("Resolve() = %+v, unexpected metadata", meta)
	}
	if got := jobCalls.Load(); got != 3 {
		t.Fatalf("jobCalls = %d, want 3", got)
	}
	if got := runCalls.Load(); got != 3 {
		t.Fatalf("runCalls = %d, want 3", got)
	}
	if len(delays) != 2 || delays[0] != 250*time.Millisecond || delays[1] != 500*time.Millisecond {
		t.Fatalf("delays = %v, want [250ms 500ms]", delays)
	}
}

func TestResolveFailsClosedAfterMissingWorkflowJobRetriesExhausted(t *testing.T) {
	const sha = "6867872491a11150b69b96d310b4ea173fba232e"
	var jobCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/repos/example/firmware/actions/runs/42":
			fmt.Fprintf(w, `{"id":42,"run_attempt":1,"head_sha":%q,"head_branch":"main",
				"path":".github/workflows/verify.yml","event":"push",
				"repository":{"id":19,"full_name":"example/firmware"}}`, sha)
		case "/repos/example/firmware/actions/runs/42/attempts/1/jobs":
			jobCalls.Add(1)
			fmt.Fprint(w, `{"total_count":0,"jobs":[]}`)
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()

	apiURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var delays []time.Duration
	resolver := MetadataResolver{
		config: MetadataConfig{Owner: "example", Repository: "firmware"},
		apiURL: apiURL,
		client: server.Client(),
		tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
		sleep: func(_ context.Context, d time.Duration) error {
			delays = append(delays, d)
			return nil
		},
	}

	_, err = resolver.Resolve(context.Background(), Job{
		Owner:         "example",
		Repository:    "firmware",
		WorkflowRunID: 42,
		JobID:         "job-1",
		WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
		DisplayName:   "verify",
		EventName:     "push",
	})
	if err == nil || err.Error() != "GitHub workflow attempt does not contain the scale-set job" {
		t.Fatalf("Resolve() error = %v, want missing job error", err)
	}
	if got := jobCalls.Load(); got != maxMetadataJobLookupAttempts {
		t.Fatalf("jobCalls = %d, want %d", got, maxMetadataJobLookupAttempts)
	}
	if len(delays) != maxMetadataJobLookupAttempts-1 || delays[0] != 250*time.Millisecond || delays[1] != 500*time.Millisecond || delays[2] != time.Second {
		t.Fatalf("delays = %v, want [250ms 500ms 1s]", delays)
	}
}

func TestResolveStopsMissingJobRetryOnContextCancel(t *testing.T) {
	const sha = "6867872491a11150b69b96d310b4ea173fba232e"
	var jobCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/repos/example/firmware/actions/runs/42":
			fmt.Fprintf(w, `{"id":42,"run_attempt":1,"head_sha":%q,"head_branch":"main",
				"path":".github/workflows/verify.yml","event":"push",
				"repository":{"id":19,"full_name":"example/firmware"}}`, sha)
		case "/repos/example/firmware/actions/runs/42/attempts/1/jobs":
			jobCalls.Add(1)
			fmt.Fprint(w, `{"total_count":0,"jobs":[]}`)
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()

	apiURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	resolver := MetadataResolver{
		config: MetadataConfig{Owner: "example", Repository: "firmware"},
		apiURL: apiURL,
		client: server.Client(),
		tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
		sleep: func(sleepCtx context.Context, _ time.Duration) error {
			cancel()
			return sleepCtx.Err()
		},
	}

	_, err = resolver.Resolve(ctx, Job{
		Owner:         "example",
		Repository:    "firmware",
		WorkflowRunID: 42,
		JobID:         "job-1",
		WorkflowRef:   "example/firmware/.github/workflows/verify.yml@refs/heads/main",
		DisplayName:   "verify",
		EventName:     "push",
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Resolve() error = %v, want context.Canceled", err)
	}
	if got := jobCalls.Load(); got != 1 {
		t.Fatalf("jobCalls = %d, want 1", got)
	}
}
