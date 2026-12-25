// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package syncclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func seedFinishedSpoolEntry(t *testing.T, sp *spool.Spool, v2 bool) spool.Entry {
	t.Helper()
	digest := strings.Repeat("a", 64)
	var (
		entry spool.Entry
		err   error
	)
	if v2 {
		entry, err = sp.BeginWithMetadata("lint-check", digest, spool.Metadata{
			Source: spool.SourceIdentity{
				Repository:     "bsikar/ra8-ci",
				Branch:         "main",
				CommitSHA:      strings.Repeat("b", 40),
				SnapshotSHA256: strings.Repeat("c", 64),
				Verification:   "verified",
			},
			Tier:            "required",
			Scope:           "safe-local-read-only",
			DeadlineSeconds: 120,
			Args:            []string{"--check"},
		})
	} else {
		entry, err = sp.Begin("lint-check", digest)
	}
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	emptySum := sha256.Sum256(nil)
	emptyHex := hex.EncodeToString(emptySum[:])
	res := executor.Result{
		TaskName:  "lint-check",
		StartedAt: entry.StartedAt,
		EndedAt:   entry.StartedAt,
		Duration:  0,
		ExitCode:  0,
		Steps: []executor.StepResult{{
			Name:         "step-1",
			StartedAt:    entry.StartedAt,
			EndedAt:      entry.StartedAt,
			Duration:     0,
			ExitCode:     0,
			StdoutSHA256: emptyHex,
			StderrSHA256: emptyHex,
		}},
	}
	finished, err := sp.Finish(entry, res, nil)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return finished
}

func TestSyncClientEndpointLifecycleAndFailureModes(t *testing.T) {
	// syncEndpoint normalization & refusals.
	for _, good := range []string{"https://ci.example.invalid", "https://ci.example.invalid?", "https://ci.example.invalid#"} {
		got, err := syncEndpoint(good)
		if err != nil || got != "https://ci.example.invalid/v1/local-runs/sync" {
			t.Fatalf("syncEndpoint(%q) = (%q,%v)", good, got, err)
		}
	}
	for _, bad := range []string{"http://ci.example.invalid", "https://user@ci.example.invalid", "https://ci.example.invalid/extra", "https://ci.example.invalid?a=1", "https://ci.example.invalid#frag"} {
		if _, err := syncEndpoint(bad); err == nil {
			t.Fatalf("syncEndpoint(%q) must fail", bad)
		}
	}

	// Live TLS server verifying full sweep: 2 v2 records synced + 1 v1 record quarantined.
	var seq atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != syncPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var entry spool.Entry
		if err := json.Unmarshal(raw, &entry); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canon, err := catalog.CanonicalJSON(raw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(canon)
		idNum := seq.Add(1)
		runID := "0195f000-0000-7000-8000-00000000010" + string(rune('0'+idNum))
		_ = json.NewEncoder(w).Encode(store.LocalRunReceipt{
			LocalID:       entry.ID,
			LocalRunID:    runID,
			PayloadSHA256: hex.EncodeToString(sum[:]),
		})
	}))
	defer srv.Close()

	sp, err := spool.Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatal(err)
	}
	seedFinishedSpoolEntry(t, sp, true)
	seedFinishedSpoolEntry(t, sp, true)
	seedFinishedSpoolEntry(t, sp, false) // v1 -> quarantined

	report, err := SyncPending(context.Background(), sp, srv.URL, srv.Client())
	if err != nil || report.Synced != 2 || report.Quarantined != 1 {
		t.Fatalf("SyncPending = %+v, err=%v; want Synced=2 Quarantined=1", report, err)
	}

	// Duplicate LocalRunID across two entries in one sweep must be refused.
	dupSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var entry spool.Entry
		_ = json.Unmarshal(raw, &entry)
		canon, _ := catalog.CanonicalJSON(raw)
		sum := sha256.Sum256(canon)
		_ = json.NewEncoder(w).Encode(store.LocalRunReceipt{
			LocalID:       entry.ID,
			LocalRunID:    "0195f000-0000-7000-8000-000000000999",
			PayloadSHA256: hex.EncodeToString(sum[:]),
		})
	}))
	defer dupSrv.Close()

	sp2, err := spool.Open(filepath.Join(t.TempDir(), "outbox2"))
	if err != nil {
		t.Fatal(err)
	}
	seedFinishedSpoolEntry(t, sp2, true)
	seedFinishedSpoolEntry(t, sp2, true)
	if _, err := SyncPending(context.Background(), sp2, dupSrv.URL, dupSrv.Client()); err == nil {
		t.Fatal("SyncPending must reject duplicate LocalRunID across distinct local entries")
	}

	// Redirect and cancellation must fail closed.
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.invalid/sink", http.StatusFound)
	}))
	defer redirSrv.Close()
	sp3, err := spool.Open(filepath.Join(t.TempDir(), "outbox3"))
	if err != nil {
		t.Fatal(err)
	}
	seedFinishedSpoolEntry(t, sp3, true)
	if _, err := SyncPending(context.Background(), sp3, redirSrv.URL, redirSrv.Client()); err == nil {
		t.Fatal("SyncPending must refuse HTTP 302 redirect")
	}

	// Concurrent nil-guard and endpoint checks under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := SyncPending(nil, sp3, srv.URL, srv.Client()); err == nil {
				t.Errorf("SyncPending(nil ctx) must fail")
			}
			_, _ = syncEndpoint(srv.URL)
		}()
	}
	wg.Wait()

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SyncPending(cancelCtx, sp3, srv.URL, srv.Client()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled SyncPending err = %v, want context.Canceled", err)
	}
}

func FuzzSyncClientEndpointAndChecks(f *testing.F) {
	f.Add("https://ci.example.invalid", "required", "safe-local-read-only", "lint-check", 60)
	f.Add("http://bad", "bogus", "bad-scope", "bad\x00task", 0)
	f.Add("https://ci.example.invalid?#", "nightly", "safe-local-write-working-tree", "", 999999)

	now := time.Now().UTC()
	f.Fuzz(func(t *testing.T, baseURL, tier, scope, task string, deadline int) {
		got, err := syncEndpoint(baseURL)
		if err == nil && !strings.HasSuffix(got, syncPath) {
			t.Fatalf("syncEndpoint(%q) = %q missing syncPath", baseURL, got)
		}
		e := spool.Entry{
			SchemaVersion:   2,
			ID:              strings.Repeat("a", 32),
			Task:            task,
			CatalogDigest:   strings.Repeat("b", 64),
			Tier:            tier,
			Scope:           scope,
			DeadlineSeconds: deadline,
			StartedAt:       now,
			FinishedAt:      &now,
		}
		_ = checkUploadedClassificationIsOneThePlaneFiles(e)
		_ = checkUploadedTaskNameIsOneThePlaneFiles(e)
		_ = checkUploadedEnvelopeIsReadable(e)
	})
}
