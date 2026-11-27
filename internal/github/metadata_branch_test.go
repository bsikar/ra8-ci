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
		wantID          int64
	}{
		{"job matches the source branch", "topic", 24},
		{"job incorrectly claims the target branch", "main", 0},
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
					fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":24,"run_id":42,"name":"verify","head_sha":%q,"head_branch":%q}]}`, sha, tc.jobBranch)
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
				DisplayName: "verify", EventName: "pull_request",
			})
			if tc.wantID == 0 {
				if err == nil {
					t.Fatal("job from the wrong branch was accepted")
				}
				return
			}
			if err != nil || result.ActionsJobID != tc.wantID || result.CommitSHA != sha {
				t.Fatalf("Resolve() = %+v, %v", result, err)
			}
		})
	}
}
