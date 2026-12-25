// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package prreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestUpsertPRCommentRefusesRedirectWithCallerHTTPClient(t *testing.T) {
	var leaked atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer evilSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/capture", http.StatusFound)
	}))
	defer apiSrv.Close()

	callerClient := &http.Client{}
	cfg := GitHubCommentConfig{
		APIBaseURL: apiSrv.URL,
		Token:      "secret-pr-token",
		HTTPClient: callerClient,
	}
	rep := Report{Repository: "bsikar/ra8-firmware", PRNumber: 42, CommitSHA: "abcdef"}

	if _, err := UpsertPRComment(context.Background(), cfg, rep); err == nil {
		t.Fatal("expected redirect response to fail rather than follow")
	}
	if leaked.Load() != 0 {
		t.Fatalf("redirect target received %d requests; bearer token leaked", leaked.Load())
	}
	if callerClient.CheckRedirect != nil || callerClient.Timeout != 0 {
		t.Fatal("caller HTTPClient was mutated")
	}
}

func TestUpsertPRCommentNilContextAndSlugTraversalAndErrorTruncation(t *testing.T) {
	rep := Report{Repository: "bsikar/ra8-firmware", PRNumber: 7}
	if _, err := UpsertPRComment(nil, GitHubCommentConfig{DryRun: true}, rep); err == nil {
		t.Fatal("expected error for nil context")
	}
	for _, badRepo := range []string{"../evil", "org/..", "./repo", "org/."} {
		if _, err := UpsertPRComment(context.Background(), GitHubCommentConfig{DryRun: true}, Report{Repository: badRepo, PRNumber: 1}); err == nil {
			t.Fatalf("expected invalid repo slug %q to fail", badRepo)
		}
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("E", 4096)))
	}))
	defer errSrv.Close()

	_, err := UpsertPRComment(context.Background(), GitHubCommentConfig{
		APIBaseURL: errSrv.URL,
		Token:      "tok",
		HTTPClient: &http.Client{},
	}, rep)
	if err == nil {
		t.Fatal("expected HTTP 500 error")
	}
	if len(err.Error()) > maxErrorBodyBytes+128 {
		t.Fatalf("error string not truncated: len=%d", len(err.Error()))
	}
}

func TestUpsertPRCommentSharedCallerClientConcurrentRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode([]githubIssueComment{})
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(githubIssueComment{ID: 99, HTMLURL: "https://example.test/c/99"})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	shared := &http.Client{Transport: srv.Client().Transport}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := UpsertPRComment(context.Background(), GitHubCommentConfig{
				APIBaseURL: srv.URL,
				Token:      "tok",
				HTTPClient: shared,
			}, Report{Repository: "bsikar/ra8-firmware", PRNumber: n + 1, CommitSHA: "deadbeef"})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent UpsertPRComment failed: %v", err)
		}
	}
}
