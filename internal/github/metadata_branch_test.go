// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestMatchesWorkflowBranch(t *testing.T) {
	const commit = "6867872491a11150b69b96d310b4ea173fba232e"
	const payload = `{"event":"pull_request","head_branch":"topic","head_sha":"6867872491a11150b69b96d310b4ea173fba232e",
		"repository":{"id":19},"pull_requests":[{"number":8,
		"base":{"ref":"main","repo":{"id":19}},"head":{"ref":"topic","sha":"6867872491a11150b69b96d310b4ea173fba232e"}}]}`
	cases := []struct {
		name   string
		branch string
		mutate func(*workflowRunResponse)
		want   bool
	}{
		{"verified base", "main", nil, true},
		{"head cannot supply target", "topic", nil, false},
		{"unassociated run", "main", func(r *workflowRunResponse) { r.PullRequests = nil }, false},
		{"ambiguous association", "main", func(r *workflowRunResponse) {
			r.PullRequests = append(r.PullRequests, r.PullRequests[0])
		}, false},
		{"other base repository", "main", func(r *workflowRunResponse) { r.Repository.ID++ }, false},
		{"different source commit", "main", func(r *workflowRunResponse) { r.HeadSHA = "000" + commit }, false},
		{"different source branch", "main", func(r *workflowRunResponse) { r.HeadBranch = "other-topic" }, false},
		{"push uses head", "topic", func(r *workflowRunResponse) { r.Event = "push" }, true},
		{"push cannot use attached PR base", "main", func(r *workflowRunResponse) { r.Event = "push" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var run workflowRunResponse
			if err := json.Unmarshal([]byte(payload), &run); err != nil {
				t.Fatal(err)
			}
			if tc.mutate != nil {
				tc.mutate(&run)
			}
			if got := run.matchesWorkflowBranch(tc.branch); got != tc.want {
				t.Fatalf("matchesWorkflowBranch(%q) = %v, want %v", tc.branch, got, tc.want)
			}
		})
	}
}

func TestResolvePRMetadataUsesTargetBranchAndSourceJob(t *testing.T) {
	const sha = "6867872491a11150b69b96d310b4ea173fba232e"
	for _, tc := range []struct {
		name, jobBranch string
		requestID       int64
		matches         []int64
		wantID          int64
		wantError       string
	}{
		{name: "direct job matches the source branch", jobBranch: "topic", matches: []int64{24}, wantID: 24},
		{name: "requested job matches the source branch", jobBranch: "topic", requestID: 17, matches: []int64{24}, wantID: 24},
		{name: "job incorrectly claims the target branch", jobBranch: "main", matches: []int64{24}, wantError: "does not contain"},
		{name: "ambiguous direct job", jobBranch: "topic", matches: []int64{24, 25}, wantError: "is ambiguous"},
		{name: "ambiguous requested job", jobBranch: "topic", requestID: 17, matches: []int64{24, 25}, wantError: "is ambiguous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.URL.Path {
				case "/repos/example/firmware/actions/runs/42":
					fmt.Fprintf(w, `{"id":42,"run_attempt":2,"head_sha":%q,"head_branch":"topic",
						"path":".github/workflows/verify.yml","event":"pull_request",
						"repository":{"id":19,"full_name":"example/firmware"},"pull_requests":[{"number":8,
						"base":{"ref":"main","repo":{"id":19}},"head":{"ref":"topic","sha":%q}}]}`, sha, sha)
				case "/repos/example/firmware/actions/runs/42/attempts/2/jobs":
					jobs := make([]string, 0, len(tc.matches))
					for _, id := range tc.matches {
						jobs = append(jobs, fmt.Sprintf(`{"id":%d,"run_id":42,"name":"verify","head_sha":%q,"head_branch":%q}`, id, sha, tc.jobBranch))
					}
					fmt.Fprintf(w, `{"total_count":%d,"jobs":[%s]}`, len(jobs), strings.Join(jobs, ","))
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
				apiURL: apiURL, client: server.Client(),
				tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
			}
			result, err := resolver.Resolve(context.Background(), Job{
				Owner: "example", Repository: "firmware", WorkflowRunID: 42, JobID: "assignment",
				WorkflowRef: "example/firmware/.github/workflows/verify.yml@refs/heads/main",
				DisplayName: "verify", EventName: "pull_request", RunnerRequestID: tc.requestID,
			})
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("Resolve() = %+v, %v, want error containing %q", result, err, tc.wantError)
				}
				return
			}
			if err != nil || result.ActionsJobID != tc.wantID || result.CommitSHA != sha {
				t.Fatalf("Resolve() = %+v, %v", result, err)
			}
		})
	}
}

func TestResolvePRMergeWorkflowRef(t *testing.T) {
	const sha = "6867872491a11150b69b96d310b4ea173fba232e"
	const newerSHA = "0123456789abcdef0123456789abcdef01234567"
	for _, tc := range []struct {
		name      string
		event     string
		wref      string
		baseRef   string
		headRepo  int64
		prNumber  int64
		prHeadSHA string
		wantBase  string
		wantError string
	}{
		{name: "same-repo PR merge ref resolves dev base", event: "pull_request", wref: "example/firmware/.github/workflows/verify.yml@refs/pull/4321/merge", baseRef: "dev", headRepo: 19, prNumber: 4321, prHeadSHA: sha, wantBase: "dev"},
		{name: "superseded PR head SHA resolves dev base", event: "pull_request", wref: "example/firmware/.github/workflows/verify.yml@refs/pull/4321/merge", baseRef: "dev", headRepo: 19, prNumber: 4321, prHeadSHA: newerSHA, wantBase: "dev"},
		{name: "fork PR merge ref is rejected", event: "pull_request", wref: "example/firmware/.github/workflows/verify.yml@refs/pull/4321/merge", baseRef: "dev", headRepo: 99, prNumber: 4321, prHeadSHA: sha, wantError: "does not match"},
		{name: "mismatched PR number is rejected", event: "pull_request", wref: "example/firmware/.github/workflows/verify.yml@refs/pull/9999/merge", baseRef: "dev", headRepo: 19, prNumber: 4321, prHeadSHA: sha, wantError: "does not match"},
		{name: "non-PR event rejects merge ref", event: "push", wref: "example/firmware/.github/workflows/verify.yml@refs/pull/4321/merge", baseRef: "dev", headRepo: 19, prNumber: 4321, prHeadSHA: sha, wantError: "not an exact branch or PR merge ref"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.URL.Path {
				case "/repos/example/firmware/actions/runs/42":
					fmt.Fprintf(w, `{"id":42,"run_attempt":1,"head_sha":%q,"head_branch":"topic",
						"path":".github/workflows/verify.yml","event":%q,
						"repository":{"id":19,"full_name":"example/firmware"},"pull_requests":[{"number":%d,
						"base":{"ref":%q,"repo":{"id":19}},"head":{"ref":"topic","sha":%q,"repo":{"id":%d}}}]}`,
						sha, tc.event, tc.prNumber, tc.baseRef, tc.prHeadSHA, tc.headRepo)
				case "/repos/example/firmware/actions/runs/42/attempts/1/jobs":
					fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":24,"run_id":42,"name":"verify","head_sha":%q,"head_branch":"topic"}]}`, sha)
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
				apiURL: apiURL, client: server.Client(),
				tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
			}
			base, err := resolver.ResolvePullRequestBaseBranch(context.Background(), Job{
				Owner: "example", Repository: "firmware", WorkflowRunID: 42, JobID: "assignment",
				WorkflowRef: tc.wref, DisplayName: "verify", EventName: tc.event, RunnerRequestID: 0,
			})
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("ResolvePullRequestBaseBranch() = %q, %v, want error containing %q", base, err, tc.wantError)
				}
				return
			}
			if err != nil || base != tc.wantBase {
				t.Fatalf("ResolvePullRequestBaseBranch() = %q, %v, want %q", base, err, tc.wantBase)
			}
		})
	}
}
