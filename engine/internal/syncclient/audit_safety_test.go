// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package syncclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
)

func newTestOutboxWithOnePending(t *testing.T) *spool.Spool {
	t.Helper()
	sp, err := spool.Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatalf("spool.Open: %v", err)
	}
	meta := spool.Metadata{
		Source: spool.SourceIdentity{
			Repository:   "bsikar/ra8-firmware",
			Branch:       "dev",
			CommitSHA:    strings.Repeat("a", 40),
			Verification: "unverified",
		},
		Tier:            "required",
		Scope:           "safe-local-read-only",
		DeadlineSeconds: 300,
	}
	entry, err := sp.BeginWithMetadata("unit-test", strings.Repeat("b", 64), meta)
	if err != nil {
		t.Fatalf("spool.BeginWithMetadata: %v", err)
	}
	res := executor.Result{
		TaskName:  "unit-test",
		StartedAt: entry.StartedAt,
		EndedAt:   entry.StartedAt,
		Duration:  0,
	}
	if _, err := sp.Finish(entry, res, nil); err != nil {
		t.Fatalf("spool.Finish: %v", err)
	}
	return sp
}

func TestSyncPendingNilContextGuard(t *testing.T) {
	sp, err := spool.Open(filepath.Join(t.TempDir(), "empty"))
	if err != nil {
		t.Fatalf("spool.Open: %v", err)
	}
	if _, err := SyncPending(nil, sp, "https://127.0.0.1:8443", &http.Client{}); err == nil {
		t.Fatal("expected error for nil context")
	}
	if _, err := SyncPending(context.Background(), nil, "https://127.0.0.1:8443", &http.Client{}); err == nil {
		t.Fatal("expected error for nil outbox")
	}
	if _, err := SyncPending(context.Background(), sp, "https://127.0.0.1:8443", nil); err == nil {
		t.Fatal("expected error for nil client")
	}
}

func TestSyncPendingRefusesRedirectsAndDoesNotMutateCallerClient(t *testing.T) {
	var redirectTargetHits atomic.Int32
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/ingest", http.StatusFound)
	}))
	defer redirectSrv.Close()

	sp := newTestOutboxWithOnePending(t)
	callerClient := &http.Client{Transport: redirectSrv.Client().Transport}

	if _, err := SyncPending(context.Background(), sp, redirectSrv.URL, callerClient); err == nil {
		t.Fatal("expected SyncPending to refuse redirect")
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("redirect target contacted %d times; redirects must be forbidden", redirectTargetHits.Load())
	}
	if callerClient.CheckRedirect != nil || callerClient.Timeout != 0 {
		t.Fatal("caller http.Client was mutated")
	}
}

func TestSyncPendingConcurrentSharedCallerClientRace(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(strings.Repeat("x", 8192)))
	}))
	defer srv.Close()

	shared := &http.Client{Transport: srv.Client().Transport}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		sp := newTestOutboxWithOnePending(t)
		wg.Add(1)
		go func(outbox *spool.Spool) {
			defer wg.Done()
			_, _ = SyncPending(context.Background(), outbox, srv.URL, shared)
		}(sp)
	}
	wg.Wait()
}
