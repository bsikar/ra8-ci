// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenRestrictsNewDirectoryAndRejectsSharedExisting(t *testing.T) {
	fresh := filepath.Join(t.TempDir(), "nested", "outbox")
	sp, err := Open(fresh)
	if err != nil {
		t.Fatalf("Open(fresh) failed: %v", err)
	}
	if sp.directory != fresh {
		t.Fatalf("unexpected directory: %q", sp.directory)
	}

	if runtime.GOOS != "windows" {
		shared := filepath.Join(t.TempDir(), "shared")
		if err := os.Mkdir(shared, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(shared, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(shared); err == nil {
			t.Fatal("expected Open to reject existing 0755 directory")
		}
	}
}
