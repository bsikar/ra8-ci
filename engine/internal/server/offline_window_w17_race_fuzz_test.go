// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/runapi"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestServerRepoCursorLogWindowAndBoundArgs(t *testing.T) {
	if !usableRepository("bsikar/ra8-ci") {
		t.Fatal("usableRepository rejected valid repo")
	}
	for _, bad := range []string{"", "bsikar/ra8-ci\n", "bad\x00repo", string([]byte{0xff}), strings.Repeat("a", 513)} {
		if usableRepository(bad) {
			t.Errorf("usableRepository(%q) = true, want false", bad)
		}
	}

	if !runEventCursorFitsPage(store.RunEventPage{Events: nil, NextAfter: 5}, 5) {
		t.Fatal("empty event page with NextAfter==after should fit")
	}
	if runEventCursorFitsPage(store.RunEventPage{Events: nil, NextAfter: 6}, 5) {
		t.Fatal("empty event page advancing cursor should not fit")
	}
	if !runEventCursorFitsPage(store.RunEventPage{Events: []store.RunEvent{{Sequence: 8}}, NextAfter: 8}, 5) {
		t.Fatal("non-empty event page matching last sequence should fit")
	}
	if runEventCursorFitsPage(store.RunEventPage{Events: []store.RunEvent{{Sequence: 8}}, NextAfter: 9}, 5) {
		t.Fatal("non-empty event page mismatching last sequence should not fit")
	}

	if !logPageFitsItsWindow(store.LogPage{Chunks: nil, NextAfter: 3, HasMore: false}, 3) {
		t.Fatal("empty final log page should fit")
	}
	if logPageFitsItsWindow(store.LogPage{Chunks: nil, NextAfter: 3, HasMore: true}, 3) {
		t.Fatal("empty log page with HasMore=true should not fit")
	}
	if !logPageFitsItsWindow(store.LogPage{Chunks: []store.LogRecord{{Sequence: 4}, {Sequence: 5}}, NextAfter: 5, HasMore: true}, 3) {
		t.Fatal("monotonic log page should fit")
	}
	if logPageFitsItsWindow(store.LogPage{Chunks: []store.LogRecord{{Sequence: 3}}, NextAfter: 3}, 3) {
		t.Fatal("chunk sequence <= after should not fit")
	}
	if logPageFitsItsWindow(store.LogPage{Chunks: []store.LogRecord{{Sequence: 5}, {Sequence: 5}}, NextAfter: 5}, 3) {
		t.Fatal("non-ascending chunk sequence should not fit")
	}

	paramDef := catalog.Task{
		Name:       "hil-param",
		ArgsSchema: catalog.ArgsSchema{Positional: []string{"board"}, Flags: []string{"mode"}},
	}
	if err := checkSubmittedArgumentsAreBound(paramDef, runapi.Task{
		Name:   "hil-param",
		Values: map[string]string{"board": "ek-ra8d2", "mode": "fast"},
		Args:   []string{"ek-ra8d2", "--mode=fast"},
	}); err != nil {
		t.Fatalf("valid bound args check = %v", err)
	}
	if err := checkSubmittedArgumentsAreBound(paramDef, runapi.Task{
		Name:   "hil-param",
		Values: map[string]string{"board": "ek-ra8d2"},
		Args:   []string{"ek-ra8d2", "--extra=1"},
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("wrong arg count = %v, want ErrInvalid", err)
	}
	if err := checkSubmittedArgumentsAreBound(paramDef, runapi.Task{
		Name:   "hil-param",
		Values: map[string]string{"board": "ek-ra8d2"},
		Args:   []string{"wrong-board"},
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("mismatched arg value = %v, want ErrInvalid", err)
	}
	if err := checkSubmittedArgumentsAreBound(paramDef, runapi.Task{
		Name:   "hil-param",
		Values: map[string]string{"unknown": "x"},
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("invalid arg schema value = %v, want ErrInvalid", err)
	}
}

func TestServerOfflineInputBoundariesAndRace(t *testing.T) {
	cat := reviewedCatalog(t)
	var safeTask catalog.Task
	foundSafe := false
	for _, name := range cat.Names() {
		def, ok := cat.Task(name)
		if ok && len(def.ArgsSchema.Positional) == 0 && len(def.ArgsSchema.Flags) == 0 && len(def.Steps) > 0 && def.IsSafeLocal() {
			safeTask = def
			foundSafe = true
			break
		}
	}
	if !foundSafe {
		t.Fatal("reviewedCatalog had no safe-local parameterless task with steps")
	}

	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(5 * time.Second)
	baseEntry := func() spool.Entry {
		fin := t1
		return spool.Entry{
			SchemaVersion:   2,
			SyncState:       "unsynced",
			ID:              "0195b6a0-0000-7000-8000-000000000001",
			CatalogDigest:   cat.Digest(),
			Task:            safeTask.Name,
			Tier:            safeTask.Tier,
			Scope:           safeTask.Scope,
			DeadlineSeconds: safeTask.DeadlineSeconds,
			StartedAt:       t0,
			FinishedAt:      &fin,
			Source: spool.SourceIdentity{
				Repository:   "bsikar/ra8-ci",
				CommitSHA:    strings.Repeat("a", 40),
				Verification: "unverified",
			},
			Result: &executor.Result{
				TaskName:  safeTask.Name,
				StartedAt: t0,
				EndedAt:   t1,
				ExitCode:  0,
				Steps: func() []executor.StepResult {
					out := make([]executor.StepResult, len(safeTask.Steps))
					for i, st := range safeTask.Steps {
						out[i] = executor.StepResult{
							Name:         st.Name,
							StartedAt:    t0,
							EndedAt:      t1,
							Duration:     5 * time.Second,
							ExitCode:     0,
							StdoutSHA256: digestOfNoBytes,
							StderrSHA256: digestOfNoBytes,
						}
					}
					return out
				}(),
			},
		}
	}

	if _, err := offlineInput(baseEntry(), nil); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil catalog offlineInput = %v", err)
	}
	eInc := baseEntry()
	eInc.Result.Steps = nil
	if inc, err := offlineInput(eInc, cat); err != nil || inc.Result != "incomplete_evidence" {
		t.Fatalf("missing-steps offlineInput = (%+v, %v)", inc, err)
	}
	if got, err := offlineInput(baseEntry(), cat); err != nil || got.Result != "succeeded" {
		t.Fatalf("valid offlineInput = (%+v, %v)", got, err)
	}
	eFail := baseEntry()
	eFail.Result.ExitCode = 1
	if got, err := offlineInput(eFail, cat); err != nil || got.Result != "failed" {
		t.Fatalf("failed offlineInput = (%+v, %v)", got, err)
	}
	eTimed := baseEntry()
	eTimed.Result.TimedOut = true
	if got, err := offlineInput(eTimed, cat); err != nil || got.Result != "timed_out" {
		t.Fatalf("timed_out offlineInput = (%+v, %v)", got, err)
	}
	eCancel := baseEntry()
	eCancel.Result.Cancelled = true
	if got, err := offlineInput(eCancel, cat); err != nil || got.Result != "cancelled" {
		t.Fatalf("cancelled offlineInput = (%+v, %v)", got, err)
	}
	eBadVer := baseEntry()
	eBadVer.Source.Verification = "verified"
	if _, err := offlineInput(eBadVer, cat); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("verified without snapshot offlineInput = %v", err)
	}
	eBadDigest := baseEntry()
	eBadDigest.Result.Steps[0].StdoutSHA256 = "bad"
	if _, err := offlineInput(eBadDigest, cat); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("bad digest offlineInput = %v", err)
	}
	eNegBytes := baseEntry()
	eNegBytes.Result.Steps[0].StderrBytes = -1
	if _, err := offlineInput(eNegBytes, cat); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("negative bytes offlineInput = %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := offlineInput(baseEntry(), cat); err != nil {
				t.Errorf("concurrent offlineInput: %v", err)
			}
			_ = usableRepository("bsikar/ra8-ci")
			_ = logPageFitsItsWindow(store.LogPage{Chunks: []store.LogRecord{{Sequence: 2}}, NextAfter: 2}, 1)
		}()
	}
	wg.Wait()
}

func TestServerCorrelationTerraformAndLogQueryRace(t *testing.T) {
	handler := withCorrelation(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health/live", nil)
	req.Header.Set(correlationHeader, "req-12345")
	handler.ServeHTTP(rec, req)
	if rec.Header().Get(correlationHeader) != "req-12345" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("valid correlation headers = %v", rec.Header())
	}

	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodGet, "/health/live", nil)
	reqBad.Header.Set(correlationHeader, "bad header\r\n")
	handler.ServeHTTP(recBad, reqBad)
	minted := recBad.Header().Get(correlationHeader)
	if !validCorrelationID(minted) || minted == "bad header\r\n" {
		t.Fatalf("bad correlation replacement = %q", minted)
	}

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete, terraformLockMethod, terraformUnlockMethod} {
		want := terraformStateActionPrefix + strings.ToLower(method)
		if got := terraformStateAction(method); got != want {
			t.Errorf("terraformStateAction(%q) = %q, want %q", method, got, want)
		}
	}
	if got := terraformStateAction("UNLOCK!#$%"); got != "terraform_state.unsupported" {
		t.Fatalf("unsupported terraformStateAction = %q", got)
	}

	validID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID() = %v", err)
	}
	if id, after, limit, ok := parseLogQuery(url.Values{"attempt_id": {validID}, "after": {"7"}, "limit": {"5"}}); !ok || id != validID || after != 7 || limit != 5 {
		t.Fatalf("parseLogQuery valid = (%q, %d, %d, %v)", id, after, limit, ok)
	}
	for _, bad := range []url.Values{
		{"attempt_id": {validID}, "extra": {"1"}},
		{"attempt_id": {"not-a-uuid"}},
		{"attempt_id": {validID, validID}},
		{"attempt_id": {validID}, "after": {"-1"}},
		{"attempt_id": {validID}, "after": {"abc"}},
		{"attempt_id": {validID}, "limit": {"0"}},
		{"attempt_id": {validID}, "limit": {"99999999"}},
	} {
		if _, _, _, ok := parseLogQuery(bad); ok {
			t.Errorf("parseLogQuery(%v) = ok, want false", bad)
		}
	}

	if v, ok := parseBoundedInt("", 10, 1, 50); !ok || v != 10 {
		t.Fatalf("parseBoundedInt empty = (%d, %v)", v, ok)
	}
	if v, ok := parseBoundedInt("25", 10, 1, 50); !ok || v != 25 {
		t.Fatalf("parseBoundedInt valid = (%d, %v)", v, ok)
	}
	for _, bad := range []string{"0", "51", "nan"} {
		if _, ok := parseBoundedInt(bad, 10, 1, 50); ok {
			t.Errorf("parseBoundedInt(%q) = ok, want false", bad)
		}
	}

	if tok, ok := bearerToken("Bearer secret-tok"); !ok || tok != "secret-tok" {
		t.Fatalf("bearerToken valid = (%q, %v)", tok, ok)
	}
	if tok, ok := bearerToken("bearer lower"); !ok || tok != "lower" {
		t.Fatalf("bearerToken lowercase = (%q, %v)", tok, ok)
	}
	for _, bad := range []string{"", "Basic abc", "Bearer ", "Bearer"} {
		if _, ok := bearerToken(bad); ok {
			t.Errorf("bearerToken(%q) = ok, want false", bad)
		}
	}

	if observedHighWaterIsStated(0) || !observedHighWaterIsStated(1) {
		t.Fatal("unexpected observedHighWaterIsStated")
	}
	if !runEventPageIsAscendingInsideTheWindow(store.RunEventPage{Events: []store.RunEvent{{Sequence: 4}, {Sequence: 7}}}, 3) {
		t.Fatal("ascending run event page rejected")
	}
	if runEventPageIsAscendingInsideTheWindow(store.RunEventPage{Events: []store.RunEvent{{Sequence: 3}}}, 3) ||
		runEventPageIsAscendingInsideTheWindow(store.RunEventPage{Events: []store.RunEvent{{Sequence: 5}, {Sequence: 5}}}, 3) {
		t.Fatal("non-ascending/out-of-window run event page accepted")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			handler.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/health/live", nil))
			_ = terraformStateAction(http.MethodGet)
			_, _, _, _ = parseLogQuery(url.Values{"attempt_id": {validID}})
		}()
	}
	wg.Wait()
}

func TestServerInvariantsStepEnvelopeAndSlowReportRace(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(10 * time.Second)
	fin := t1
	entry := spool.Entry{
		StartedAt:  t0,
		FinishedAt: &fin,
		Result:     &executor.Result{ExitCode: 0, Steps: []executor.StepResult{{Name: "s1", ExitCode: 0}}},
	}
	if err := checkLocalExitCodesNameAChildThatRan(entry); err != nil {
		t.Fatalf("valid exit codes = %v", err)
	}
	if err := checkLocalExitCodesNameAChildThatRan(spool.Entry{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil result = %v", err)
	}
	badExit := entry
	badExit.Result = &executor.Result{ExitCode: -2}
	if err := checkLocalExitCodesNameAChildThatRan(badExit); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("exit -2 = %v", err)
	}
	badStepExit := entry
	badStepExit.Result = &executor.Result{ExitCode: 0, Steps: []executor.StepResult{{Name: "s1", ExitCode: -5}}}
	if err := checkLocalExitCodesNameAChildThatRan(badStepExit); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("step exit -5 = %v", err)
	}

	nonEmpty := strings.Repeat("a", 64)
	if err := checkLocalStepCountsAgreeWithTheDigest(executor.StepResult{
		Name: "s1", StdoutBytes: 0, StdoutSHA256: digestOfNoBytes, StderrBytes: 4, StderrSHA256: nonEmpty,
	}); err != nil {
		t.Fatalf("valid step counts/digest = %v", err)
	}
	if err := checkLocalStepCountsAgreeWithTheDigest(executor.StepResult{
		Name: "s1", StdoutBytes: 0, StdoutSHA256: nonEmpty, StderrBytes: 0, StderrSHA256: digestOfNoBytes,
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("0 bytes + non-empty digest = %v", err)
	}
	if err := checkLocalStepCountsAgreeWithTheDigest(executor.StepResult{
		Name: "s1", StdoutBytes: 5, StdoutSHA256: digestOfNoBytes, StderrBytes: 0, StderrSHA256: digestOfNoBytes,
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("5 bytes + empty digest = %v", err)
	}

	goodStep := executor.StepResult{Name: "s1", StartedAt: t0, EndedAt: t1, Duration: 5 * time.Second}
	if err := checkLocalStepIsStated(goodStep, entry); err != nil {
		t.Fatalf("valid checkLocalStepIsStated = %v", err)
	}
	beforeStep := goodStep
	beforeStep.StartedAt = t0.Add(-time.Second)
	if err := checkLocalStepIsStated(beforeStep, entry); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("step before envelope = %v", err)
	}
	longStep := goodStep
	longStep.Duration = 20 * time.Second
	if err := checkLocalStepIsStated(longStep, entry); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("step duration > envelope = %v", err)
	}

	cpuPct := 42.5
	ramPct := 60.0
	overRAM := 101.0
	nanVal := math.NaN()
	goodRow := store.SlowTask{
		Samples: 3, ResourceSamples: 2, MedianSeconds: 1.0, P95Seconds: 2.0, MaximumSeconds: 3.0,
		MeanStartLoad: 0.5, MeanHostLoad: 1.0, PeakHostLoad: 2.0, MeanRAMFreeBytes: 1024, MeanHostCores: 4,
		MeanCPUBusyPct: &cpuPct, MeanRAMUsedPct: &ramPct,
	}
	if !slowReportRowsAddUp([]store.SlowTask{goodRow}) {
		t.Fatal("valid slowReportRowsAddUp rejected")
	}
	for i, mutate := range []func(*store.SlowTask){
		func(r *store.SlowTask) { r.Samples = 0 },
		func(r *store.SlowTask) { r.ResourceSamples = -1 },
		func(r *store.SlowTask) { r.MedianSeconds = math.NaN() },
		func(r *store.SlowTask) { r.MedianSeconds = 5.0 },
		func(r *store.SlowTask) { r.MeanHostLoad = 3.0 },
		func(r *store.SlowTask) { r.MeanCPUBusyPct = &nanVal },
		func(r *store.SlowTask) { r.MeanRAMUsedPct = &overRAM },
	} {
		row := goodRow
		mutate(&row)
		if slowReportRowsAddUp([]store.SlowTask{row}) {
			t.Errorf("bad slowReportRow[%d] accepted", i)
		}
	}
}

func FuzzServerRepoCursorAndLogWindow(f *testing.F) {
	f.Add("bsikar/ra8-ci", int64(5), int64(6), int64(7), false)
	f.Add("bad\nrepo", int64(10), int64(5), int64(10), true)
	f.Add("", int64(0), int64(0), int64(0), false)

	f.Fuzz(func(t *testing.T, repo string, after, seq, nextAfter int64, hasMore bool) {
		if usableRepository(repo) && strings.ContainsAny(repo, "\r\n\x00") {
			t.Fatalf("usableRepository accepted control char in %q", repo)
		}
		_ = terraformStateAction(repo)
		_ = validCorrelationID(repo)
		_, _ = parseBoundedInt(repo, 10, 1, 100)
		_, _ = bearerToken(repo)
		evPage := store.RunEventPage{
			Events:    []store.RunEvent{{Sequence: seq}},
			NextAfter: nextAfter,
		}
		_ = runEventCursorFitsPage(evPage, after)
		_ = runEventPageIsAscendingInsideTheWindow(evPage, after)
		_ = logPageFitsItsWindow(store.LogPage{
			Chunks:    []store.LogRecord{{Sequence: seq}},
			NextAfter: nextAfter,
			HasMore:   hasMore,
		}, after)
	})
}
