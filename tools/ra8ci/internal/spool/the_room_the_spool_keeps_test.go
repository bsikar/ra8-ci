// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/executor"
	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

const roomDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func roomSpool(t *testing.T) *Spool {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "outbox")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(directory); err != nil {
		t.Fatalf("make %s owner-only: %v", directory, err)
	}
	s, err := Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The spool keeps exactly MaxUnsyncedRuns runs: the last one fits, the next
// is refused by name, and a sync receipt frees a place again.
func TestTheSpoolKeepsMaxUnsyncedRunsAndRefusesTheNext(t *testing.T) {
	s := roomSpool(t)
	var first Entry
	for i := 0; i < MaxUnsyncedRuns; i++ {
		entry, err := s.Begin("format-check", roomDigest)
		if err != nil {
			t.Fatalf("run %d of %d was refused: %v", i+1, MaxUnsyncedRuns, err)
		}
		if i == 0 {
			first = entry
		}
	}
	if _, err := s.Begin("format-check", roomDigest); !errors.Is(err, ErrSpoolFull) {
		t.Fatalf("run %d was not refused as a full spool: %v", MaxUnsyncedRuns+1, err)
	}
	result := executor.Result{TaskName: "format-check", StartedAt: time.Now().UTC(), ExitCode: 0}
	if _, err := s.Finish(first, result, nil); err != nil {
		t.Fatalf("finish the first run: %v", err)
	}
	if err := s.MarkSynced(first.ID, "server-run-1"); err != nil {
		t.Fatalf("receipt for the first run: %v", err)
	}
	if _, err := s.Begin("format-check", roomDigest); err != nil {
		t.Fatalf("a receipt did not free a place: %v", err)
	}
}

// A record past MaxRecordBytes is refused before anything reaches the
// directory, and one at the limit is written.
func TestARecordPastMaxRecordBytesIsRefusedBeforeItIsWritten(t *testing.T) {
	s := roomSpool(t)
	// json.Marshal of a string adds two quotes; the newline adds one more.
	atLimit := strings.Repeat("x", MaxRecordBytes-3)
	if err := s.write("at-limit.json", atLimit); err != nil {
		t.Fatalf("a record of exactly MaxRecordBytes was refused: %v", err)
	}
	if err := s.write("past-limit.json", atLimit+"x"); err == nil {
		t.Fatal("a record of MaxRecordBytes+1 was written")
	}
	if _, err := os.Lstat(filepath.Join(s.directory, "past-limit.json")); !os.IsNotExist(err) {
		t.Fatalf("the refused record reached the directory: %v", err)
	}
	entries, err := os.ReadDir(s.directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".ra8ci-") {
			t.Fatalf("a refused write left a temporary file: %s", entry.Name())
		}
	}
}
