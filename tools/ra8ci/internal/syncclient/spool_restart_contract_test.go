// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package syncclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/executor"
	"github.com/bsikar/ra8ci/internal/spool"
	"github.com/bsikar/ra8ci/internal/store"
	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

type crashableIngestServer struct {
	mu          sync.Mutex
	dropAckOnce bool
	uploads     int
	receipts    map[string]store.LocalRunReceipt
}

func (s *crashableIngestServer) serve(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upload body: %v", err)
			return
		}
		var record spool.Entry
		if err := json.Unmarshal(body, &record); err != nil {
			t.Errorf("decode spool record: %v", err)
			return
		}
		canonical, err := catalog.CanonicalJSON(body)
		if err != nil {
			t.Errorf("canonicalize upload JSON: %v", err)
			return
		}
		sum := sha256.Sum256(canonical)
		receipt := s.commit(t, record.ID, hex.EncodeToString(sum[:]))
		s.mu.Lock()
		drop := s.dropAckOnce
		s.dropAckOnce = false
		s.mu.Unlock()
		if drop {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(receipt)
	}
}

func (s *crashableIngestServer) commit(t *testing.T, localID, payloadHash string) store.LocalRunReceipt {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploads++
	if s.receipts == nil {
		s.receipts = make(map[string]store.LocalRunReceipt)
	}
	if existing, ok := s.receipts[localID]; ok {
		if existing.PayloadSHA256 != payloadHash {
			t.Fatalf("replay mutated payload hash: got %s, want %s", payloadHash, existing.PayloadSHA256)
		}
		return existing
	}
	runID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	created := store.LocalRunReceipt{
		LocalRunID: runID, LocalID: localID, PayloadSHA256: payloadHash,
	}
	s.receipts[localID] = created
	return created
}

func recordCompletedOfflineRun(t *testing.T, directory string) spool.Entry {
	t.Helper()
	outbox, err := spool.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	started, err := outbox.BeginWithMetadata("format-check", strings.Repeat("a", 64), spool.Metadata{
		Source: spool.SourceIdentity{
			Repository: "fixture-owner/ra8-firmware", CommitSHA: strings.Repeat("b", 40),
			Verification: "unverified",
		},
		Tier: "required", Scope: "safe-local-read-only", DeadlineSeconds: 900,
	})
	if err != nil {
		t.Fatal(err)
	}
	finished, err := outbox.Finish(started, executor.Result{TaskName: "format-check", ExitCode: 0}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return finished
}

func TestSpoolRestartContractRecoversLostAcknowledgementIdempotently(t *testing.T) {
	directory := t.TempDir()
	if err := testprivatefile.OwnerOnly(directory); err != nil {
		t.Fatalf("make %s owner-only: %v", directory, err)
	}
	finished := recordCompletedOfflineRun(t, directory)
	ingest := &crashableIngestServer{dropAckOnce: true}
	server := httptest.NewTLSServer(ingest.serve(t))
	defer server.Close()

	firstOutbox, err := spool.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := SyncPending(ctx, firstOutbox, server.URL, server.Client()); err == nil {
		t.Fatal("dropped acknowledgement succeeded without writing a local receipt")
	}
	if _, err := os.Stat(filepath.Join(directory, finished.ID+".synced.json")); !os.IsNotExist(err) {
		t.Fatalf("synced receipt existed before acknowledgement completed: %v", err)
	}

	reopened, err := spool.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := reopened.Pending()
	if err != nil || len(pending) != 1 || pending[0].ID != finished.ID {
		t.Fatalf("pending after crash = %+v, %v", pending, err)
	}
	report, err := SyncPending(ctx, reopened, server.URL, server.Client())
	if err != nil || report.Synced != 1 || report.Quarantined != 0 {
		t.Fatalf("resumed SyncPending = %+v, %v", report, err)
	}
	if pending, err := reopened.Pending(); err != nil || len(pending) != 0 {
		t.Fatalf("pending after resume = %+v, %v", pending, err)
	}
	if ingest.uploads != 2 || len(ingest.receipts) != 1 {
		t.Fatalf("uploads=%d distinct_ingests=%d, want 2 uploads reconciled to 1 run", ingest.uploads, len(ingest.receipts))
	}
}

func TestSpoolRestartContractLeavesCrashedStartOutOfPendingUpload(t *testing.T) {
	directory := t.TempDir()
	if err := testprivatefile.OwnerOnly(directory); err != nil {
		t.Fatalf("make %s owner-only: %v", directory, err)
	}
	firstOutbox, err := spool.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	started, err := firstOutbox.Begin("format-check", strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, started.ID+".started.json")); err != nil {
		t.Fatalf("durable start record missing: %v", err)
	}

	reopened, err := spool.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := reopened.Pending()
	if err != nil || len(pending) != 0 {
		t.Fatalf("unfinished crashed run appeared in Pending: %+v, %v", pending, err)
	}
}
