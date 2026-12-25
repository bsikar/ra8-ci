// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
)

func sampleMetadata() Metadata {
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
		DeadlineSeconds: 120,
		Args:            []string{"--check"},
	}
}

func sampleResult(task string, startedAt time.Time) executor.Result {
	emptySum := sha256.Sum256(nil)
	emptyHex := hex.EncodeToString(emptySum[:])
	s0 := startedAt
	s1 := startedAt
	return executor.Result{
		TaskName:  task,
		StartedAt: s0,
		EndedAt:   s1,
		Duration:  0,
		ExitCode:  0,
		Steps: []executor.StepResult{{
			Name:         "step-1",
			StartedAt:    s0,
			EndedAt:      s1,
			Duration:     0,
			ExitCode:     0,
			StdoutSHA256: emptyHex,
			StderrSHA256: emptyHex,
		}},
	}
}

func TestSpoolConcurrentBeginFinishPendingAndMarkSynced(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	sp, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	digest := strings.Repeat("c", 64)
	meta := sampleMetadata()

	const workers = 8
	ids := make([]string, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			entry, err := sp.BeginWithMetadata("lint-check", digest, meta)
			if err != nil {
				t.Errorf("worker %d BeginWithMetadata: %v", idx, err)
				return
			}
			ids[idx] = entry.ID
			res := sampleResult("lint-check", entry.StartedAt)
			if _, err := sp.Finish(entry, res, nil); err != nil {
				t.Errorf("worker %d Finish: %v", idx, err)
				return
			}
			if _, err := sp.Pending(); err != nil {
				t.Errorf("worker %d Pending: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	pending, err := sp.Pending()
	if err != nil || len(pending) != workers {
		t.Fatalf("Pending = %d entries, err=%v, want %d", len(pending), err, workers)
	}

	targetID := ids[0]
	var wins atomic.Int32
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sp.MarkSynced(targetID, "0195f000-0000-7000-8000-000000000099"); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent MarkSynced wins = %d, want 1", wins.Load())
	}

	for _, id := range ids[1:] {
		if err := sp.MarkSynced(id, "0195f000-0000-7000-8000-000000000099"); err != nil {
			t.Fatalf("MarkSynced(%s): %v", id, err)
		}
	}
	pending, err = sp.Pending()
	if err != nil || len(pending) != 0 {
		t.Fatalf("Pending after full sync = %d, err=%v, want 0", len(pending), err)
	}
}

func TestSpoolBoundaryAndCorruptDiskStates(t *testing.T) {
	if _, err := defaultDirectory("linux", func(k string) string {
		if k == "RA8_CI_STATE_DIR" {
			return "relative/path"
		}
		return ""
	}, os.UserHomeDir); err == nil {
		t.Fatal("defaultDirectory must reject relative RA8_CI_STATE_DIR")
	}
	if _, err := defaultDirectory("windows", func(string) string { return "" }, os.UserHomeDir); err == nil {
		t.Fatal("defaultDirectory on windows must require LOCALAPPDATA")
	}
	if got, err := defaultDirectory("windows", func(k string) string {
		if k == "LOCALAPPDATA" {
			return `C:\Users\ci\AppData\Local`
		}
		return ""
	}, os.UserHomeDir); err != nil || !strings.Contains(got, "outbox") {
		t.Fatalf("windows defaultDirectory = %q, err=%v", got, err)
	}

	if _, err := Open("relative-outbox"); err == nil {
		t.Fatal("Open must reject relative directory")
	}
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "real")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(link); err == nil {
			t.Fatal("Open must reject symlinked directory")
		}
	}

	dir := filepath.Join(t.TempDir(), "outbox")
	sp, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	digest := strings.Repeat("d", 64)

	badMeta := sampleMetadata()
	badMeta.Tier = "unknown-tier"
	if _, err := sp.BeginWithMetadata("lint", digest, badMeta); err == nil {
		t.Fatal("BeginWithMetadata must reject unknown tier")
	}
	badMeta = sampleMetadata()
	badMeta.DeadlineSeconds = 0
	if _, err := sp.BeginWithMetadata("lint", digest, badMeta); err == nil {
		t.Fatal("BeginWithMetadata must reject zero deadline")
	}
	badMeta = sampleMetadata()
	badMeta.Args = []string{"bad\x00arg"}
	if _, err := sp.BeginWithMetadata("lint", digest, badMeta); err == nil {
		t.Fatal("BeginWithMetadata must reject NUL byte in args")
	}

	entry, err := sp.Begin("lint", digest)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	badRes := sampleResult("other-task", entry.StartedAt)
	if _, err := sp.Finish(entry, badRes, nil); err == nil {
		t.Fatal("Finish must reject result naming a different task")
	}
	dualStop := sampleResult("lint", entry.StartedAt)
	dualStop.Steps[0].TimedOut = true
	dualStop.Steps[0].Cancelled = true
	if _, err := sp.Finish(entry, dualStop, errors.New("boom")); err == nil {
		t.Fatal("Finish must reject step with both TimedOut and Cancelled true")
	}

	corruptID := strings.Repeat("e", 32)
	if err := os.WriteFile(filepath.Join(dir, corruptID+".finished.json"), []byte("{truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Pending(); err == nil {
		t.Fatal("Pending must fail on corrupt finished record")
	}
	_ = os.Remove(filepath.Join(dir, corruptID+".finished.json"))

	if err := os.WriteFile(filepath.Join(dir, "not-a-valid-id.finished.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Pending(); err == nil {
		t.Fatal("Pending must reject invalid finished filename")
	}
}

func FuzzSpoolIDDigestAndPendingCorrupt(f *testing.F) {
	f.Add(strings.Repeat("a", 32), strings.Repeat("b", 64), []byte(`{"id":"bad"}`))
	f.Add("UPPERCASE", "short", []byte(`{`))
	f.Add("../escape", strings.Repeat("0", 40), []byte{})

	f.Fuzz(func(t *testing.T, id, digest string, raw []byte) {
		if validID(id) && len(id) != 32 {
			t.Fatalf("validID accepted wrong length %q", id)
		}
		if hexDigest(digest, 64) && len(digest) != 64 {
			t.Fatalf("hexDigest(64) accepted wrong length %q", digest)
		}
		if len(raw) > 8192 {
			return
		}
		dir := filepath.Join(t.TempDir(), "fz")
		sp, err := Open(dir)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		fid := strings.Repeat("f", 32)
		if err := os.WriteFile(filepath.Join(dir, fid+".finished.json"), raw, 0o600); err != nil {
			t.Fatalf("write finished: %v", err)
		}
		_, _ = sp.Pending()
	})
}
