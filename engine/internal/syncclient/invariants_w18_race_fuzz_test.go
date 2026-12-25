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
	"os"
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

func sampleValidW18Entry(now time.Time) spool.Entry {
	start := now.Add(-10 * time.Second).UTC()
	end := now.UTC()
	sha64 := strings.Repeat("a", 64)
	sha40 := strings.Repeat("b", 40)
	return spool.Entry{
		SchemaVersion:   2,
		ID:              "0195f900000070008000000000000001",
		Task:            "gate",
		Tier:            "required",
		Scope:           "safe-local-read-only",
		DeadlineSeconds: 60,
		CatalogDigest:   sha64,
		Args:            []string{"--fast"},
		Source: spool.SourceIdentity{
			Repository:     "bsikar/ra8-ci",
			Branch:         "main",
			CommitSHA:      sha40,
			SnapshotSHA256: sha64,
			Verification:   "verified",
		},
		StartedAt:  start,
		FinishedAt: &end,
		Result: &executor.Result{
			TaskName:  "gate",
			StartedAt: start.Add(time.Second),
			EndedAt:   end.Add(-time.Second),
			Duration:  8 * time.Second,
			ExitCode:  0,
			Steps: []executor.StepResult{
				{
					Name:         "check",
					StartedAt:    start.Add(time.Second),
					EndedAt:      end.Add(-time.Second),
					Duration:     8 * time.Second,
					ExitCode:     0,
					StdoutSHA256: sha64,
					StderrSHA256: sha64,
					StdoutBytes:  12,
					StderrBytes:  0,
				},
			},
		},
	}
}

func TestW18EnvelopeAndExecutionInvariants(t *testing.T) {
	now := time.Now().UTC()
	base := sampleValidW18Entry(now)

	// Valid baseline passes every door.
	for name, fn := range map[string]func(spool.Entry) error{
		"schema":         checkSchemaVersionIsKnown,
		"sourceIdentity": checkUploadedSourceIdentityIsStated,
		"envelope":       checkUploadedEnvelopeIsReadable,
		"resultTask":     checkUploadedResultNamesItsTask,
		"exits":          checkUploadedExitsAreOnesARunnerCouldReport,
		"logEvidence":    checkUploadedLogEvidenceWasMeasured,
		"catalogDigest":  checkUploadedCatalogDigestIsStated,
		"classification": checkUploadedClassificationIsOneThePlaneFiles,
		"taskName":       checkUploadedTaskNameIsOneThePlaneFiles,
		"args":           checkUploadedArgumentsAreOnesThePlaneWillFile,
		"steps":          checkUploadedStepsAreOnesThePlaneWillFile,
		"stepEndings":    checkUploadedStepEndingsAreOnesThePlaneFiles,
		"stepWindows":    checkUploadedStepWindowsWereMeasured,
		"attemptWindow":  checkUploadedAttemptWindowFitsTheRecord,
		"sourceNames":    checkUploadedSourceNamesOneThePlaneFiles,
		"executorError":  checkUploadedExecutorErrorIsOneThePlaneWillFile,
	} {
		if err := fn(base); err != nil {
			t.Fatalf("valid entry failed %s: %v", name, err)
		}
	}

	// Source identity doors
	e := base
	e.Source.Repository = ""
	if !errors.Is(checkUploadedSourceIdentityIsStated(e), errUnstatedSourceIdentity) {
		t.Fatal("empty repo should fail")
	}
	e = base
	e.Source.CommitSHA = "short"
	if !errors.Is(checkUploadedSourceIdentityIsStated(e), errUnstatedSourceIdentity) {
		t.Fatal("bad commit should fail")
	}
	e = base
	e.Source.Verification = "unknown"
	if !errors.Is(checkUploadedSourceIdentityIsStated(e), errUnstatedSourceIdentity) {
		t.Fatal("bad verification should fail")
	}
	e = base
	e.Source.SnapshotSHA256 = "bad"
	if !errors.Is(checkUploadedSourceIdentityIsStated(e), errUnstatedSourceIdentity) {
		t.Fatal("verified without 64-hex snapshot should fail")
	}
	e = base
	e.Source.Verification = "unverified"
	if !errors.Is(checkUploadedSourceIdentityIsStated(e), errUnstatedSourceIdentity) {
		t.Fatal("unverified with snapshot should fail")
	}
	e.Source.SnapshotSHA256 = ""
	if err := checkUploadedSourceIdentityIsStated(e); err != nil {
		t.Fatalf("clean unverified source failed: %v", err)
	}

	// Schema, catalog digest, classification, result task name
	e = base
	e.SchemaVersion = 3
	if !errors.Is(checkSchemaVersionIsKnown(e), errUnknownSchemaVersion) {
		t.Fatal("schema v3 should fail")
	}
	e = base
	e.CatalogDigest = strings.Repeat("A", 64)
	if !errors.Is(checkUploadedCatalogDigestIsStated(e), errUnstatedCatalogDigest) {
		t.Fatal("uppercase catalog digest should fail")
	}
	e = base
	e.Tier = "bogus"
	if !errors.Is(checkUploadedClassificationIsOneThePlaneFiles(e), errUnfilableClassification) {
		t.Fatal("bogus tier should fail")
	}
	e = base
	e.Scope = "hil"
	if !errors.Is(checkUploadedClassificationIsOneThePlaneFiles(e), errUnfilableClassification) {
		t.Fatal("hil scope should fail local classification")
	}
	e = base
	e.DeadlineSeconds = 0
	if !errors.Is(checkUploadedClassificationIsOneThePlaneFiles(e), errUnfilableClassification) {
		t.Fatal("zero deadline should fail")
	}
	e = base
	resCopy := *base.Result
	resCopy.TaskName = "other-task"
	e.Result = &resCopy
	if !errors.Is(checkUploadedResultNamesItsTask(e), errResultNamesAnotherTask) {
		t.Fatal("mismatched result task name should fail")
	}

	// Source names, task name, arguments, envelope, record size
	e = base
	e.Source.Repository = strings.Repeat("r", maxFilableSourceBytes+1)
	if !errors.Is(checkUploadedSourceNamesOneThePlaneFiles(e), errUnfilableSource) {
		t.Fatal("overlong repository should fail")
	}
	e = base
	e.Source.Branch = strings.Repeat("b", maxFilableSourceBytes+1)
	if !errors.Is(checkUploadedSourceNamesOneThePlaneFiles(e), errUnfilableSource) {
		t.Fatal("overlong branch should fail")
	}
	e = base
	e.Source.Branch = "bad\x1bbranch"
	if !errors.Is(checkUploadedSourceNamesOneThePlaneFiles(e), errUnfilableSource) {
		t.Fatal("control char in branch should fail")
	}
	e = base
	e.Task = ""
	if !errors.Is(checkUploadedTaskNameIsOneThePlaneFiles(e), errUnfilableTaskName) {
		t.Fatal("empty task name should fail")
	}
	e = base
	e.Task = strings.Repeat("t", maxFilableTaskNameBytes+1)
	if !errors.Is(checkUploadedTaskNameIsOneThePlaneFiles(e), errUnfilableTaskName) {
		t.Fatal("overlong task name should fail")
	}
	e = base
	e.Task = " gate "
	if !errors.Is(checkUploadedTaskNameIsOneThePlaneFiles(e), errUnfilableTaskName) {
		t.Fatal("padded task name should fail")
	}
	e = base
	e.Task = "gate\x7f"
	if !errors.Is(checkUploadedTaskNameIsOneThePlaneFiles(e), errUnfilableTaskName) {
		t.Fatal("DEL in task name should fail")
	}

	e = base
	e.Args = make([]string, maxUploadableArguments+1)
	if !errors.Is(checkUploadedArgumentsAreOnesThePlaneWillFile(e), errUnfilableArguments) {
		t.Fatal("too many args should fail")
	}
	e = base
	e.Args = []string{string([]byte{0xff})}
	if !errors.Is(checkUploadedArgumentsAreOnesThePlaneWillFile(e), errUnfilableArguments) {
		t.Fatal("invalid UTF-8 arg should fail")
	}
	e = base
	e.Args = []string{"ok\x00nul"}
	if !errors.Is(checkUploadedArgumentsAreOnesThePlaneWillFile(e), errUnfilableArguments) {
		t.Fatal("NUL arg should fail")
	}

	e = base
	e.FinishedAt = nil
	if !errors.Is(checkUploadedEnvelopeIsReadable(e), errUnreadableEnvelope) {
		t.Fatal("nil FinishedAt should fail")
	}
	e = base
	e.StartedAt = time.Time{}
	if !errors.Is(checkUploadedEnvelopeIsReadable(e), errUnreadableEnvelope) {
		t.Fatal("zero StartedAt should fail")
	}
	e = base
	tooLate := base.StartedAt.Add(maxUploadedEnvelope + time.Second)
	e.FinishedAt = &tooLate
	if !errors.Is(checkUploadedEnvelopeIsReadable(e), errUnreadableEnvelope) {
		t.Fatal("oversized envelope span should fail")
	}
	if !errors.Is(checkUploadedRecordFitsTheOfflineDoor(make([]byte, maxUploadedRecordBytes+1)), errRecordExceedsOfflineDoor) {
		t.Fatal("oversized record body should fail")
	}

	// Execution doors: attempt window, step endings, executor error, exits, log evidence, step windows, steps
	e = base
	rBad := *base.Result
	rBad.StartedAt = base.StartedAt.Add(-time.Second)
	e.Result = &rBad
	if !errors.Is(checkUploadedAttemptWindowFitsTheRecord(e), errUnfilableAttemptWindow) {
		t.Fatal("attempt start before record start should fail")
	}
	rBad = *base.Result
	rBad.EndedAt = base.FinishedAt.Add(time.Second)
	e.Result = &rBad
	if !errors.Is(checkUploadedAttemptWindowFitsTheRecord(e), errUnfilableAttemptWindow) {
		t.Fatal("attempt end after record end should fail")
	}

	e = base
	rEnd := *base.Result
	rEnd.Steps = []executor.StepResult{{Name: "s1", TimedOut: true, Cancelled: true}}
	e.Result = &rEnd
	if !errors.Is(checkUploadedStepEndingsAreOnesThePlaneFiles(e), errContradictoryEnding) {
		t.Fatal("TimedOut && Cancelled step should fail")
	}

	e = base
	e.Error = strings.Repeat("e", maxFilableExecutorErrorBytes+1)
	if !errors.Is(checkUploadedExecutorErrorIsOneThePlaneWillFile(e), errUnfilableExecutorError) {
		t.Fatal("overlong executor error should fail")
	}
	e.Error = string([]byte{0xff})
	if !errors.Is(checkUploadedExecutorErrorIsOneThePlaneWillFile(e), errUnfilableExecutorError) {
		t.Fatal("invalid UTF-8 executor error should fail")
	}
	e.Error = "has\x00nul"
	if !errors.Is(checkUploadedExecutorErrorIsOneThePlaneWillFile(e), errUnfilableExecutorError) {
		t.Fatal("NUL executor error should fail")
	}

	if !errors.Is(reportableExit(-2, "rec"), errUnreportableExit) {
		t.Fatal("exit -2 should fail")
	}
	if err := reportableExit(-1, "rec"); err != nil {
		t.Fatalf("exit -1 should pass: %v", err)
	}
	if err := reportableExit(0x7fffffff, "rec"); err != nil {
		t.Fatalf("31-bit exit should pass: %v", err)
	}

	badStep := base.Result.Steps[0]
	badStep.StdoutSHA256 = "short"
	if !errors.Is(logEvidenceWasMeasured(badStep), errUnmeasuredLogEvidence) {
		t.Fatal("bad stdout SHA should fail")
	}
	badStep = base.Result.Steps[0]
	badStep.StderrSHA256 = "short"
	if !errors.Is(logEvidenceWasMeasured(badStep), errUnmeasuredLogEvidence) {
		t.Fatal("bad stderr SHA should fail")
	}
	badStep = base.Result.Steps[0]
	badStep.StderrBytes = -1
	if !errors.Is(logEvidenceWasMeasured(badStep), errUnmeasuredLogEvidence) {
		t.Fatal("negative stderr bytes should fail")
	}

	// Step window edge cases
	stepCases := []executor.StepResult{
		{Name: "", StartedAt: time.Time{}, EndedAt: now},
		{Name: "s", StartedAt: now, EndedAt: now.Add(-time.Second)},
		{Name: "s", StartedAt: base.StartedAt.Add(-time.Second), EndedAt: now},
		{Name: "s", StartedAt: base.StartedAt, EndedAt: base.FinishedAt.Add(time.Second)},
		{Name: "s", StartedAt: base.StartedAt, EndedAt: *base.FinishedAt, Duration: -time.Millisecond},
		{Name: "s", StartedAt: base.StartedAt, EndedAt: base.StartedAt.Add(time.Second), Duration: time.Second + uploadedClockDisagreement + time.Millisecond},
	}
	for i, sc := range stepCases {
		e = base
		rc := *base.Result
		rc.Steps = []executor.StepResult{sc}
		e.Result = &rc
		if !errors.Is(checkUploadedStepWindowsWereMeasured(e), errUnmeasuredStepWindow) {
			t.Fatalf("stepCases[%d] expected errUnmeasuredStepWindow", i)
		}
	}

	// Step keys & count
	e = base
	rc := *base.Result
	rc.Steps = make([]executor.StepResult, maxFilableSteps+1)
	e.Result = &rc
	if !errors.Is(checkUploadedStepsAreOnesThePlaneWillFile(e), errUnfilableSteps) {
		t.Fatal("too many steps should fail")
	}
	for _, badKey := range []string{"", strings.Repeat("k", maxFilableStepKeyBytes+1), "bad\tkey", string([]byte{0xff})} {
		rc.Steps = []executor.StepResult{{Name: badKey}}
		if !errors.Is(checkUploadedStepsAreOnesThePlaneWillFile(e), errUnfilableSteps) {
			t.Fatalf("bad step key %q should fail", badKey)
		}
	}
	rc.Steps = []executor.StepResult{{Name: "dup"}, {Name: "dup"}}
	if !errors.Is(checkUploadedStepsAreOnesThePlaneWillFile(e), errUnfilableSteps) {
		t.Fatal("duplicate step key should fail")
	}

	// Durable run identity claim check
	if err := checkDurableRunIsUnclaimed(nil, "l1", store.LocalRunReceipt{LocalRunID: "r1"}); err != nil {
		t.Fatal("nil map should pass")
	}
	claimed := map[string]string{}
	if err := checkDurableRunIsUnclaimed(claimed, "l1", store.LocalRunReceipt{LocalRunID: "r1"}); err != nil {
		t.Fatalf("first claim failed: %v", err)
	}
	if err := checkDurableRunIsUnclaimed(claimed, "l2", store.LocalRunReceipt{LocalRunID: "r1"}); err == nil {
		t.Fatal("duplicate LocalRunID claim should fail")
	}
}

func writeSpooledTerminalRecord(t *testing.T, dir string, entry spool.Entry) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	startCopy := entry
	startCopy.FinishedAt = nil
	startCopy.Result = nil
	startCopy.Error = ""
	startCopy.SyncState = "running"
	entry.SyncState = "unsynced"
	startBytes, err := json.Marshal(startCopy)
	if err != nil {
		t.Fatal(err)
	}
	termBytes, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, entry.ID+".started.json"), startBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, entry.ID+".finished.json"), termBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestW18SyncPendingEndToEndFailuresAndConcurrency(t *testing.T) {
	var mode atomic.Int32
	var runSeq atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var entry spool.Entry
		if err := json.Unmarshal(body, &entry); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, err := catalog.CanonicalJSON(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(canonical)
		digest := hex.EncodeToString(sum[:])

		switch mode.Load() {
		case 0:
			n := runSeq.Add(1)
			runID, _ := store.NewID()
			_ = n
			_ = json.NewEncoder(w).Encode(store.LocalRunReceipt{
				LocalID:       entry.ID,
				LocalRunID:    runID,
				PayloadSHA256: digest,
			})
		case 1:
			// Duplicate LocalRunID across two distinct entries
			_ = json.NewEncoder(w).Encode(store.LocalRunReceipt{
				LocalID:       entry.ID,
				LocalRunID:    "0195f999-0000-7000-8000-000000000099",
				PayloadSHA256: digest,
			})
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
		case 3:
			_, _ = w.Write([]byte(strings.Repeat("x", 5000)))
		case 4:
			_, _ = w.Write([]byte(`{"local_id":"bad","unknown":1}`))
		default:
			_ = json.NewEncoder(w).Encode(store.LocalRunReceipt{
				LocalID:       entry.ID,
				LocalRunID:    "0195f999-0000-7000-8000-000000000088",
				PayloadSHA256: strings.Repeat("0", 64),
			})
		}
	}))
	defer srv.Close()

	// Basic guards
	if _, err := SyncPending(nil, nil, srv.URL, srv.Client()); err == nil {
		t.Fatal("nil args should fail SyncPending")
	}
	dir := filepath.Join(t.TempDir(), "spool")
	outbox, err := spool.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SyncPending(context.Background(), outbox, "http://127.0.0.1:8080", srv.Client()); err == nil {
		t.Fatal("non-HTTPS URL should fail SyncPending")
	}

	// Happy path: 1 legacy v1 (quarantined) + 2 valid v2 records synced.
	now := time.Now().UTC()
	v1 := sampleValidW18Entry(now)
	v1.ID = "0195f900000070008000000000000010"
	v1.SchemaVersion = 1
	v1.Source = spool.SourceIdentity{}
	writeSpooledTerminalRecord(t, dir, v1)

	v2a := sampleValidW18Entry(now)
	v2a.ID = "0195f900000070008000000000000011"
	writeSpooledTerminalRecord(t, dir, v2a)

	v2b := sampleValidW18Entry(now)
	v2b.ID = "0195f900000070008000000000000012"
	writeSpooledTerminalRecord(t, dir, v2b)

	rep, err := SyncPending(context.Background(), outbox, srv.URL, srv.Client())
	if err != nil || rep.Synced != 2 || rep.Quarantined != 1 {
		t.Fatalf("happy SyncPending = %+v, %v", rep, err)
	}

	// Failure modes: duplicate LocalRunID, HTTP 500, oversized receipt, unknown field, wrong digest
	for _, m := range []int32{1, 2, 3, 4, 5} {
		mode.Store(m)
		d := filepath.Join(t.TempDir(), "s")
		ob, err := spool.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		e1 := sampleValidW18Entry(now)
		e1.ID = "0195f900000070008000000000000021"
		writeSpooledTerminalRecord(t, d, e1)
		if m == 1 {
			e2 := sampleValidW18Entry(now)
			e2.ID = "0195f900000070008000000000000022"
			writeSpooledTerminalRecord(t, d, e2)
		}
		if _, err := SyncPending(context.Background(), ob, srv.URL, srv.Client()); err == nil {
			t.Fatalf("mode %d expected error from SyncPending", m)
		}
	}

	// Concurrent SyncPending across 6 isolated outboxes under -race
	mode.Store(0)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			d := filepath.Join(t.TempDir(), "c")
			ob, oErr := spool.Open(d)
			if oErr != nil {
				t.Errorf("open[%d]: %v", idx, oErr)
				return
			}
			e := sampleValidW18Entry(now)
			e.ID = "0195f90000007000800000000000003" + string(rune('0'+idx))
			writeSpooledTerminalRecord(t, d, e)
			r, sErr := SyncPending(context.Background(), ob, srv.URL, srv.Client())
			if sErr != nil || r.Synced != 1 {
				t.Errorf("concurrent SyncPending[%d]: %+v, %v", idx, r, sErr)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzSyncClientInvariantsW18(f *testing.F) {
	f.Add("gate", "bsikar/ra8-ci", "main", strings.Repeat("a", 40), strings.Repeat("b", 64), "verified", "required", "safe-local-read-only", 60, 0, "check", "")
	f.Add(" bad ", "repo\x00", "br\x1b", "short", "UPPER", "unknown", "badtier", "hil", 0, -2, "s\t1", "err\x00")

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, task, repo, branch, commit, digest, ver, tier, scope string, deadline, exitCode int, stepName, execErr string) {
		end := now
		e := spool.Entry{
			SchemaVersion:   2,
			ID:              "0195f900000070008000000000000001",
			Task:            task,
			Tier:            tier,
			Scope:           scope,
			DeadlineSeconds: deadline,
			CatalogDigest:   digest,
			Args:            []string{stepName},
			Error:           execErr,
			Source: spool.SourceIdentity{
				Repository:     repo,
				Branch:         branch,
				CommitSHA:      commit,
				SnapshotSHA256: digest,
				Verification:   ver,
			},
			StartedAt:  now.Add(-5 * time.Second),
			FinishedAt: &end,
			Result: &executor.Result{
				TaskName:  task,
				StartedAt: now.Add(-4 * time.Second),
				EndedAt:   now.Add(-time.Second),
				Duration:  3 * time.Second,
				ExitCode:  exitCode,
				Steps: []executor.StepResult{
					{
						Name:         stepName,
						StartedAt:    now.Add(-4 * time.Second),
						EndedAt:      now.Add(-time.Second),
						Duration:     3 * time.Second,
						ExitCode:     exitCode,
						StdoutSHA256: digest,
						StderrSHA256: digest,
					},
				},
			},
		}
		_ = checkUploadedSourceIdentityIsStated(e)
		_ = checkUploadedCatalogDigestIsStated(e)
		_ = checkUploadedClassificationIsOneThePlaneFiles(e)
		_ = checkUploadedResultNamesItsTask(e)
		_ = checkUploadedSourceNamesOneThePlaneFiles(e)
		_ = checkUploadedTaskNameIsOneThePlaneFiles(e)
		_ = checkUploadedArgumentsAreOnesThePlaneWillFile(e)
		_ = checkUploadedEnvelopeIsReadable(e)
		_ = checkUploadedAttemptWindowFitsTheRecord(e)
		_ = checkUploadedStepEndingsAreOnesThePlaneFiles(e)
		_ = checkUploadedExecutorErrorIsOneThePlaneWillFile(e)
		_ = checkUploadedExitsAreOnesARunnerCouldReport(e)
		_ = checkUploadedLogEvidenceWasMeasured(e)
		_ = checkUploadedStepWindowsWereMeasured(e)
		_ = checkUploadedStepsAreOnesThePlaneWillFile(e)
	})
}
