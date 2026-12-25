// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
)

func validW19Metadata() Metadata {
	return Metadata{
		Source: SourceIdentity{
			Repository:     "bsikar/ra8-ci",
			Branch:         "main",
			CommitSHA:      strings.Repeat("a", 40),
			SnapshotSHA256: strings.Repeat("b", 64),
			Verification:   "verified",
		},
		Tier:            "required",
		Scope:           "safe-local-read-only",
		DeadlineSeconds: 60,
		Args:            []string{"--fast"},
	}
}

func validW19Result(start, end time.Time) executor.Result {
	sha := strings.Repeat("c", 64)
	dur := end.Sub(start)
	if dur < 0 {
		dur = 0
	}
	return executor.Result{
		TaskName:  "gate",
		StartedAt: start,
		EndedAt:   end,
		Duration:  dur,
		ExitCode:  0,
		Steps: []executor.StepResult{
			{
				Name:         "check",
				StartedAt:    start,
				EndedAt:      end,
				Duration:     dur,
				ExitCode:     0,
				StdoutSHA256: sha,
				StderrSHA256: sha,
				StdoutBytes:  10,
				StderrBytes:  0,
			},
		},
	}
}

func TestW19DefaultDirectoryAndBeginInvariants(t *testing.T) {
	// DefaultDirectory uses current process env; test defaultDirectory across OS/env matrices.
	t.Setenv("RA8_CI_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	if dir, err := DefaultDirectory(); err != nil || !filepath.IsAbs(dir) {
		t.Fatalf("DefaultDirectory with RA8_CI_STATE_DIR: %q, %v", dir, err)
	}

	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	okHome := func() (string, error) { return "/home/testuser", nil }
	errHome := func() (string, error) { return "", errors.New("no home") }

	if _, err := defaultDirectory("linux", envMap(map[string]string{"RA8_CI_STATE_DIR": "rel/dir"}), okHome); err == nil {
		t.Fatal("relative RA8_CI_STATE_DIR should fail")
	}
	if _, err := defaultDirectory("windows", envMap(map[string]string{}), okHome); err == nil {
		t.Fatal("windows missing LOCALAPPDATA should fail")
	}
	if dir, err := defaultDirectory("windows", envMap(map[string]string{"LOCALAPPDATA": "/app/local"}), okHome); err != nil || !strings.HasSuffix(filepath.ToSlash(dir), "/ra8ci/outbox") {
		t.Fatalf("windows LOCALAPPDATA: %q, %v", dir, err)
	}
	if _, err := defaultDirectory("linux", envMap(map[string]string{"XDG_STATE_HOME": "relative"}), okHome); err == nil {
		t.Fatal("relative XDG_STATE_HOME should fail")
	}
	if _, err := defaultDirectory("linux", envMap(map[string]string{}), errHome); err == nil {
		t.Fatal("userHome error should propagate")
	}
	if dir, err := defaultDirectory("linux", envMap(map[string]string{}), okHome); err != nil || !strings.HasSuffix(filepath.ToSlash(dir), "/.local/state/ra8ci/outbox") {
		t.Fatalf("linux fallback home: %q, %v", dir, err)
	}

	// Classification, arguments, identities
	if !errors.Is(checkTheClassificationIsOneThePlaneFiles("bogus", "safe-local-read-only"), errUnfilableClassification) {
		t.Fatal("bogus tier should fail")
	}
	if !errors.Is(checkTheClassificationIsOneThePlaneFiles("required", "hil"), errUnfilableClassification) {
		t.Fatal("hil scope should fail")
	}
	if err := checkTheClassificationIsOneThePlaneFiles("nightly", "safe-local-write-working-tree"); err != nil {
		t.Fatalf("valid classification failed: %v", err)
	}

	if !errors.Is(checkArgumentsAreOnesThePlaneWillFile(make([]string, maxLocalRunArguments+1)), errUnfilableArguments) {
		t.Fatal("too many args should fail")
	}
	if !errors.Is(checkArgumentsAreOnesThePlaneWillFile([]string{string([]byte{0xff})}), errUnfilableArguments) {
		t.Fatal("invalid UTF-8 arg should fail")
	}
	if !errors.Is(checkArgumentsAreOnesThePlaneWillFile([]string{"a\x00b"}), errUnfilableArguments) {
		t.Fatal("NUL arg should fail")
	}

	src := validW19Metadata().Source
	if !errors.Is(checkIdentitiesAreOnesThePlaneWillFile("", src), errUnfilableIdentity) {
		t.Fatal("empty task should fail")
	}
	if !errors.Is(checkIdentitiesAreOnesThePlaneWillFile(strings.Repeat("t", maxFilableTaskBytes+1), src), errUnfilableIdentity) {
		t.Fatal("overlong task should fail")
	}
	if !errors.Is(checkIdentitiesAreOnesThePlaneWillFile(" gate ", src), errUnfilableIdentity) {
		t.Fatal("padded task should fail")
	}
	badSrc := src
	badSrc.Repository = strings.Repeat("r", maxFilableSourceBytes+1)
	if !errors.Is(checkIdentitiesAreOnesThePlaneWillFile("gate", badSrc), errUnfilableIdentity) {
		t.Fatal("overlong repo should fail")
	}
	badSrc = src
	badSrc.Branch = strings.Repeat("b", maxFilableSourceBytes+1)
	if !errors.Is(checkIdentitiesAreOnesThePlaneWillFile("gate", badSrc), errUnfilableIdentity) {
		t.Fatal("overlong branch should fail")
	}
	badSrc = src
	badSrc.Branch = "feat\x1b[31m"
	if !errors.Is(checkIdentitiesAreOnesThePlaneWillFile("gate", badSrc), errUnfilableIdentity) {
		t.Fatal("control char in branch should fail")
	}
	if textThePlaneCanFile(string([]byte{0xff})) || textThePlaneCanFile("a\x7fb") || textThePlaneCanFile("a\u0085b") {
		t.Fatal("textThePlaneCanFile accepted invalid text")
	}

	// checkTheRetiredRecordIsAFileThisSpoolWrote, receiptRetiresRecord, acknowledgedRun, readRegularFile
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkTheRetiredRecordIsAFileThisSpoolWrote(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file expected ErrNotExist, got %v", err)
	}
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(checkTheRetiredRecordIsAFileThisSpoolWrote(sub), errRetiredRecordIsNotAFile) {
		t.Fatal("directory should fail checkTheRetiredRecordIsAFileThisSpoolWrote")
	}

	id := strings.Repeat("1", 32)
	otherID := strings.Repeat("2", 32)
	recPath := filepath.Join(dir, id+".synced.json")
	if retired, err := receiptRetiresRecord(recPath, id); err != nil || retired {
		t.Fatalf("missing receipt: retired=%v err=%v", retired, err)
	}
	if err := os.WriteFile(recPath, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := receiptRetiresRecord(recPath, id); !errors.Is(err, errReceiptDisagrees) {
		t.Fatalf("invalid JSON receipt expected errReceiptDisagrees, got %v", err)
	}
	if err := os.WriteFile(recPath, []byte(`{"local_id":"`+otherID+`","server_run_id":"srv-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := receiptRetiresRecord(recPath, id); !errors.Is(err, errReceiptDisagrees) {
		t.Fatalf("mismatched local_id expected errReceiptDisagrees, got %v", err)
	}
	if err := os.WriteFile(recPath, []byte(`{"local_id":"`+id+`","server_run_id":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := receiptRetiresRecord(recPath, id); !errors.Is(err, errReceiptDisagrees) {
		t.Fatalf("empty server_run_id expected errReceiptDisagrees, got %v", err)
	}
	if err := os.WriteFile(recPath, []byte(`{"local_id":"`+id+`","server_run_id":"srv-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if retired, err := receiptRetiresRecord(recPath, id); err != nil || !retired {
		t.Fatalf("valid receipt: retired=%v err=%v", retired, err)
	}
	if acknowledgedRun(id) != "local run "+id || acknowledgedRun("") != "no local run" || !strings.Contains(acknowledgedRun("bad"), "could not have written") {
		t.Fatal("acknowledgedRun formatting mismatch")
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(recPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readRegularFile(recPath); err == nil {
			t.Fatal("world-readable spool record should fail readRegularFile")
		}
		_ = os.Chmod(recPath, 0o600)
	}
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(recPath, linkPath); err == nil {
		if _, err := readRegularFile(linkPath); err == nil {
			t.Fatal("symlink should fail readRegularFile")
		}
	}
}

func TestW19FinishInvariantsAndSpoolConcurrency(t *testing.T) {
	now := time.Now().UTC()
	start := now.Add(-10 * time.Second)
	end := now
	res := validW19Result(start.Add(time.Second), end.Add(-time.Second))
	base := Entry{
		SchemaVersion:   2,
		ID:              strings.Repeat("a", 32),
		Task:            "gate",
		CatalogDigest:   strings.Repeat("b", 64),
		Source:          validW19Metadata().Source,
		Tier:            "required",
		Scope:           "safe-local-read-only",
		DeadlineSeconds: 60,
		Args:            []string{"--fast"},
		StartedAt:       start,
		FinishedAt:      &end,
		Result:          &res,
		SyncState:       "unsynced",
	}

	// checkTheDurationWasMeasured
	if err := checkTheDurationWasMeasured(res); err != nil {
		t.Fatalf("valid duration failed: %v", err)
	}
	rDur := res
	rDur.Duration = -time.Millisecond
	if err := checkTheDurationWasMeasured(rDur); err == nil {
		t.Fatal("negative duration should fail")
	}
	rDur = res
	rDur.Duration = time.Hour
	if err := checkTheDurationWasMeasured(rDur); err == nil {
		t.Fatal("duration exceeding envelope should fail")
	}

	// checkEachStepCanBeNamed
	if err := checkEachStepCanBeNamed(res); err != nil {
		t.Fatalf("valid step name failed: %v", err)
	}
	rSteps := res
	rSteps.Steps = make([]executor.StepResult, 129)
	if err := checkEachStepCanBeNamed(rSteps); err == nil {
		t.Fatal("too many steps should fail")
	}
	for _, badName := range []string{"", strings.Repeat("s", 129), "bad\nname", string([]byte{0xff})} {
		rSteps.Steps = []executor.StepResult{{Name: badName}}
		if err := checkEachStepCanBeNamed(rSteps); err == nil {
			t.Fatalf("bad step name %q should fail", badName)
		}
	}
	rSteps.Steps = []executor.StepResult{{Name: "dup"}, {Name: "dup"}}
	if err := checkEachStepCanBeNamed(rSteps); err == nil {
		t.Fatal("duplicate step name should fail")
	}

	// checkTheErrorIsOneThePlaneWillFile, checkTheEvidenceWasMeasured, checkTheExitsWereReported
	if err := checkTheErrorIsOneThePlaneWillFile(string([]byte{0xff})); err == nil {
		t.Fatal("invalid UTF-8 error should fail")
	}
	if err := checkTheErrorIsOneThePlaneWillFile("has\x00nul"); err == nil {
		t.Fatal("NUL error should fail")
	}
	if err := checkTheErrorIsOneThePlaneWillFile("ordinary failure"); err != nil {
		t.Fatalf("valid error failed: %v", err)
	}

	rEv := res
	rEv.Steps = []executor.StepResult{{Name: "", StdoutSHA256: "short", StderrSHA256: strings.Repeat("c", 64)}}
	if err := checkTheEvidenceWasMeasured(rEv); err == nil {
		t.Fatal("bad stdout SHA should fail")
	}
	rEv.Steps = []executor.StepResult{{Name: "s", StdoutSHA256: strings.Repeat("c", 64), StderrSHA256: "short"}}
	if err := checkTheEvidenceWasMeasured(rEv); err == nil {
		t.Fatal("bad stderr SHA should fail")
	}
	rEv.Steps = []executor.StepResult{{Name: "s", StdoutSHA256: strings.Repeat("c", 64), StderrSHA256: strings.Repeat("c", 64), StdoutBytes: -1}}
	if err := checkTheEvidenceWasMeasured(rEv); err == nil {
		t.Fatal("negative stdout bytes should fail")
	}

	rExit := res
	rExit.ExitCode = -2
	if err := checkTheExitsWereReported(rExit); err == nil {
		t.Fatal("exit -2 should fail")
	}
	if err := reportableExit(-1, "rec"); err != nil {
		t.Fatalf("exit -1 should pass: %v", err)
	}

	// checkFinishMatchesStart mismatches
	started := base
	started.FinishedAt = nil
	started.Result = nil
	started.SyncState = "running"
	if err := checkFinishMatchesStart(started, base); err != nil {
		t.Fatalf("matching start/finish failed: %v", err)
	}
	mutations := []func(*Entry){
		func(e *Entry) { e.SchemaVersion = 1 },
		func(e *Entry) { e.ID = strings.Repeat("f", 32) },
		func(e *Entry) { e.Task = "other" },
		func(e *Entry) { e.CatalogDigest = strings.Repeat("d", 64) },
		func(e *Entry) { e.Source.Branch = "dev" },
		func(e *Entry) { e.Tier = "optional" },
		func(e *Entry) { e.Scope = "safe-local-write-working-tree" },
		func(e *Entry) { e.DeadlineSeconds = 120 },
		func(e *Entry) { e.Args = []string{"--other"} },
		func(e *Entry) { e.StartedAt = start.Add(time.Second) },
	}
	for i, mutate := range mutations {
		bad := base
		mutate(&bad)
		if err := checkFinishMatchesStart(started, bad); err == nil {
			t.Fatalf("mutation[%d] unexpectedly matched start record", i)
		}
	}

	// checkStepWindowsFitTheRecord & checkStampsAreInOrder
	if err := checkStepWindowsFitTheRecord(base); err != nil {
		t.Fatalf("valid step windows failed: %v", err)
	}
	if err := checkStampsAreInOrder(base); err != nil {
		t.Fatalf("valid stamps failed: %v", err)
	}
	noFin := base
	noFin.FinishedAt = nil
	if !errors.Is(checkStampsAreInOrder(noFin), errStampsOutOfOrder) {
		t.Fatal("nil FinishedAt should fail checkStampsAreInOrder")
	}
	beforeStart := start.Add(-time.Second)
	backwards := base
	backwards.FinishedAt = &beforeStart
	if !errors.Is(checkStampsAreInOrder(backwards), errStampsOutOfOrder) {
		t.Fatal("FinishedAt < StartedAt should fail checkStampsAreInOrder")
	}
	rWin := res
	rWin.StartedAt = start.Add(-time.Second)
	badWin := base
	badWin.Result = &rWin
	if !errors.Is(checkStampsAreInOrder(badWin), errStampsOutOfOrder) {
		t.Fatal("Result.StartedAt < StartedAt should fail")
	}
	rWin = res
	rWin.EndedAt = end.Add(time.Second)
	badWin.Result = &rWin
	if !errors.Is(checkStampsAreInOrder(badWin), errStampsOutOfOrder) {
		t.Fatal("Result.EndedAt > FinishedAt should fail")
	}

	stepWinCases := []executor.StepResult{
		{Name: "", StartedAt: time.Time{}, EndedAt: end},
		{Name: "s", StartedAt: end, EndedAt: start},
		{Name: "s", StartedAt: start.Add(-time.Second), EndedAt: end},
		{Name: "s", StartedAt: start, EndedAt: end.Add(time.Second)},
		{Name: "s", StartedAt: start, EndedAt: end, Duration: -time.Second},
		{Name: "s", StartedAt: start, EndedAt: end, Duration: time.Hour},
	}
	for i, sc := range stepWinCases {
		rSW := res
		rSW.Steps = []executor.StepResult{sc}
		eSW := base
		eSW.Result = &rSW
		if err := checkStepWindowsFitTheRecord(eSW); err == nil {
			t.Fatalf("stepWinCases[%d] unexpectedly passed", i)
		}
	}

	// Concurrent -race Spool lifecycle across 8 goroutines
	spDir := filepath.Join(t.TempDir(), "outbox")
	sp, err := Open(spDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	var wg sync.WaitGroup
	meta := validW19Metadata()
	digest := strings.Repeat("e", 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			entry, bErr := sp.BeginWithMetadata("gate", digest, meta)
			if bErr != nil {
				t.Errorf("BeginWithMetadata[%d]: %v", idx, bErr)
				return
			}
			time.Sleep(time.Millisecond)
			stepEnd := time.Now().UTC()
			if stepEnd.Before(entry.StartedAt) {
				stepEnd = entry.StartedAt
			}
			r := validW19Result(entry.StartedAt, stepEnd)
			if _, fErr := sp.Finish(entry, r, nil); fErr != nil {
				t.Errorf("Finish[%d]: %v", idx, fErr)
				return
			}
			if _, pErr := sp.Pending(); pErr != nil {
				t.Errorf("Pending[%d]: %v", idx, pErr)
				return
			}
			if mErr := sp.MarkSynced(entry.ID, "srv-run-01"); mErr != nil {
				t.Errorf("MarkSynced[%d]: %v", idx, mErr)
			}
		}(i)
	}
	wg.Wait()
	pending, err := sp.Pending()
	if err != nil || len(pending) != 0 {
		t.Fatalf("expected 0 pending after all MarkSynced, got %d, %v", len(pending), err)
	}
}

func FuzzSpoolInvariantsW19(f *testing.F) {
	f.Add("required", "safe-local-read-only", "gate", "bsikar/ra8-ci", "main", strings.Repeat("a", 32), "ok-err")
	f.Add("bad", "hil", " pad ", "repo\x00", "br\x1b", "short", "err\x00nul")

	f.Fuzz(func(t *testing.T, tier, scope, task, repo, branch, id, msg string) {
		_ = checkTheClassificationIsOneThePlaneFiles(tier, scope)
		_ = checkArgumentsAreOnesThePlaneWillFile([]string{task, repo})
		_ = checkIdentitiesAreOnesThePlaneWillFile(task, SourceIdentity{Repository: repo, Branch: branch})
		_ = acknowledgedRun(id)
		_ = validID(id)
		_ = hexDigest(id, 32)
		_ = checkTheErrorIsOneThePlaneWillFile(msg)
		_ = checkEachStepCanBeNamed(executor.Result{Steps: []executor.StepResult{{Name: task}}})
	})
}
