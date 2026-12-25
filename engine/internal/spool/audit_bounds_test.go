// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSpoolRejectsOversizedRecords(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	sp, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	id := strings.Repeat("a", 32)
	oversized := bytes.Repeat([]byte(" "), maxRecordBytes+64)

	startedPath := filepath.Join(dir, id+".started.json")
	if err := os.WriteFile(startedPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.readStarted(id); err == nil {
		t.Fatal("expected readStarted to reject oversized start record")
	}

	finishedPath := filepath.Join(dir, id+".finished.json")
	if err := os.WriteFile(finishedPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFile(finishedPath); err == nil {
		t.Fatal("expected readRegularFile to reject oversized terminal record")
	}
	if _, err := sp.Pending(); err == nil {
		t.Fatal("expected Pending to fail on oversized terminal record")
	}
}

func TestSpoolRejectsSymlinkStartedRecord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix permissions")
	}
	dir := filepath.Join(t.TempDir(), "outbox")
	sp, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id := strings.Repeat("b", 32)
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(`{"id":"`+id+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, id+".started.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.readStarted(id); err == nil {
		t.Fatal("expected readStarted to reject symlink")
	}
}
