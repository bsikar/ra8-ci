// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/correlate"
	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestServerInvariantsPaginationAndCorrelationMiddleware(t *testing.T) {
	// Log page window invariants.
	if !logPageFitsItsWindow(store.LogPage{NextAfter: 5, HasMore: false}, 5) {
		t.Fatal("empty log page preserving cursor must be valid")
	}
	if logPageFitsItsWindow(store.LogPage{NextAfter: 6, HasMore: false}, 5) {
		t.Fatal("empty log page advancing cursor must be rejected")
	}
	if logPageFitsItsWindow(store.LogPage{NextAfter: 5, HasMore: true}, 5) {
		t.Fatal("empty log page claiming HasMore must be rejected")
	}
	if !logPageFitsItsWindow(store.LogPage{
		Chunks:    []store.LogRecord{{Sequence: 6}, {Sequence: 7}},
		NextAfter: 7,
	}, 5) {
		t.Fatal("strictly ascending log page inside window must be valid")
	}
	if logPageFitsItsWindow(store.LogPage{
		Chunks:    []store.LogRecord{{Sequence: 5}, {Sequence: 7}},
		NextAfter: 7,
	}, 5) {
		t.Fatal("chunk at or below after must be rejected")
	}
	if logPageFitsItsWindow(store.LogPage{
		Chunks:    []store.LogRecord{{Sequence: 8}, {Sequence: 7}},
		NextAfter: 7,
	}, 5) {
		t.Fatal("out-of-order log chunks must be rejected")
	}

	// Run event cursor & ordering invariants.
	if !runEventCursorFitsPage(store.RunEventPage{NextAfter: 10}, 10) {
		t.Fatal("empty run event page matching cursor must be valid")
	}
	if runEventCursorFitsPage(store.RunEventPage{Events: []store.RunEvent{{Sequence: 11}}, NextAfter: 12}, 10) {
		t.Fatal("run event page cursor skipping ahead of last event must be rejected")
	}
	if !runEventPageIsAscendingInsideTheWindow(store.RunEventPage{
		Events:    []store.RunEvent{{Sequence: 11}, {Sequence: 12}},
		NextAfter: 12,
	}, 10) {
		t.Fatal("ascending run event page must be valid")
	}
	if runEventPageIsAscendingInsideTheWindow(store.RunEventPage{
		Events:    []store.RunEvent{{Sequence: 11}, {Sequence: 11}},
		NextAfter: 11,
	}, 10) {
		t.Fatal("duplicate run event sequence must be rejected")
	}

	// Terraform state audited action allowlist.
	for _, m := range []string{"GET", "POST", "DELETE", "LOCK", "UNLOCK"} {
		if got := terraformStateAction(m); got != "terraform_state."+strings.ToLower(m) {
			t.Fatalf("terraformStateAction(%q) = %q", m, got)
		}
	}
	if got := terraformStateAction("PROPFIND!#$"); got != "terraform_state.unsupported" {
		t.Fatalf("unsupported method action = %q", got)
	}

	// Repository argument, high-water, slow report, and offline step invariants.
	if !usableRepository("bsikar/ra8-ci") || usableRepository("") || usableRepository("bad\nline") || usableRepository("\xff") || usableRepository(strings.Repeat("a", maxRepositoryLength+1)) {
		t.Fatal("usableRepository boundary check failed")
	}
	if observedHighWaterIsStated(0) || !observedHighWaterIsStated(1) {
		t.Fatal("observedHighWaterIsStated boundary check failed")
	}
	if !measured(1.5) || measured(math.NaN()) || measured(math.Inf(1)) || measured(-1) {
		t.Fatal("measured boundary check failed")
	}
	ramOK := 62.5
	ramBad := 105.0
	if !slowReportRowsAddUp([]store.SlowTask{{Samples: 3, MedianSeconds: 10, P95Seconds: 12, MaximumSeconds: 15, MeanHostLoad: 1, PeakHostLoad: 2, MeanRAMUsedPct: &ramOK}}) {
		t.Fatal("valid slow report row must pass")
	}
	if slowReportRowsAddUp([]store.SlowTask{{Samples: 0, MedianSeconds: 10, P95Seconds: 12, MaximumSeconds: 15}}) {
		t.Fatal("zero-sample slow report row must fail")
	}
	if slowReportRowsAddUp([]store.SlowTask{{Samples: 3, MedianSeconds: 14, P95Seconds: 12, MaximumSeconds: 15}}) {
		t.Fatal("inverted percentile slow report row must fail")
	}
	if slowReportRowsAddUp([]store.SlowTask{{Samples: 3, MedianSeconds: 10, P95Seconds: 12, MaximumSeconds: 15, MeanRAMUsedPct: &ramBad}}) {
		t.Fatal("RAM pct > 100 slow report row must fail")
	}

	emptySum := sha256.Sum256(nil)
	emptyHex := hex.EncodeToString(emptySum[:])
	t0 := time.Now().UTC()
	t1 := t0.Add(2 * time.Second)
	step := executor.StepResult{
		Name:         "check",
		StartedAt:    t0,
		EndedAt:      t1,
		Duration:     time.Second,
		ExitCode:     0,
		StdoutSHA256: emptyHex,
		StderrSHA256: emptyHex,
	}
	entry := spool.Entry{
		StartedAt:  t0,
		FinishedAt: &t1,
		Result:     &executor.Result{ExitCode: 0, Steps: []executor.StepResult{step}},
	}
	if err := checkLocalStepIsStated(step, entry); err != nil {
		t.Fatalf("checkLocalStepIsStated valid: %v", err)
	}
	if err := checkLocalStepEvidenceIsMeasured(step); err != nil {
		t.Fatalf("checkLocalStepEvidenceIsMeasured valid: %v", err)
	}
	if err := checkLocalStepCountsAgreeWithTheDigest(step); err != nil {
		t.Fatalf("checkLocalStepCountsAgreeWithTheDigest valid: %v", err)
	}
	if err := checkLocalExitCodesNameAChildThatRan(entry); err != nil {
		t.Fatalf("checkLocalExitCodesNameAChildThatRan valid: %v", err)
	}
	badStep := step
	badStep.StdoutBytes = 10 // contradicts digest of empty bytes
	if err := checkLocalStepCountsAgreeWithTheDigest(badStep); err == nil {
		t.Fatal("nonzero bytes with empty-digest must fail")
	}

	// Concurrent withCorrelation middleware test under -race.
	handler := withCorrelation(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if id := w.Header().Get(correlationHeader); !validCorrelationID(id) {
			t.Errorf("invalid correlation ID on response: %q", id)
		}
		if nosniff := w.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q, want nosniff", nosniff)
		}
		w.WriteHeader(http.StatusOK)
	}))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			if idx%3 == 0 {
				req.Header.Set(correlate.Header, "valid-corr-123")
			} else if idx%3 == 1 {
				req.Header.Set(correlate.Header, "bad\r\nid")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			got := rec.Header().Get(correlate.Header)
			if !validCorrelationID(got) {
				t.Errorf("response header carried invalid correlation ID %q", got)
			}
			if idx%3 == 0 && got != "valid-corr-123" {
				t.Errorf("valid correlation ID was not preserved: got %q", got)
			}
			if idx%3 == 1 && got == "bad\r\nid" {
				t.Error("malformed correlation ID was echoed back")
			}
		}(g)
	}
	wg.Wait()
}

func FuzzServerPaginationRepoAndActionGuards(f *testing.F) {
	f.Add("LOCK", "bsikar/ra8-ci", "corr-1", int64(5), int64(6), int64(7), strings.Repeat("a", 64))
	f.Add("PROPFIND!#$", "../escape", "bad\nid", int64(10), int64(10), int64(9), "short")
	f.Add("", "", "", int64(0), int64(1), int64(1), "")

	f.Fuzz(func(t *testing.T, method, repo, corr string, after, s1, s2 int64, digest string) {
		act := terraformStateAction(method)
		if !strings.HasPrefix(act, terraformStateActionPrefix) {
			t.Fatalf("terraformStateAction(%q) missing prefix: %q", method, act)
		}
		_ = usableRepository(repo)
		_ = validCorrelationID(corr)
		_ = logPageFitsItsWindow(store.LogPage{
			Chunks:    []store.LogRecord{{Sequence: s1}, {Sequence: s2}},
			NextAfter: s2,
		}, after)
		_ = runEventCursorFitsPage(store.RunEventPage{
			Events:    []store.RunEvent{{Sequence: s1}, {Sequence: s2}},
			NextAfter: s2,
		}, after)
		_ = runEventPageIsAscendingInsideTheWindow(store.RunEventPage{
			Events:    []store.RunEvent{{Sequence: s1}, {Sequence: s2}},
			NextAfter: s2,
		}, after)
		_ = checkLocalStepEvidenceIsMeasured(executor.StepResult{
			Name:         "s",
			StdoutSHA256: digest,
			StderrSHA256: digest,
			StdoutBytes:  s1,
			StderrBytes:  s2,
		})
	})
}
