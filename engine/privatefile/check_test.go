// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package privatefile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRestrictDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "restricted")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := CheckDirectory(dir); err == nil {
			t.Fatal("expected CheckDirectory to reject 0755 directory")
		}
	}
	if err := RestrictDirectory(dir); err != nil {
		t.Fatalf("RestrictDirectory failed: %v", err)
	}
	if err := CheckDirectory(dir); err != nil {
		t.Fatalf("CheckDirectory failed after RestrictDirectory: %v", err)
	}
	file := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestrictDirectory(file); err == nil {
		t.Fatal("expected RestrictDirectory to reject non-directory")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(t.TempDir(), "dir-link")
		if err := os.Symlink(dir, link); err != nil {
			t.Fatal(err)
		}
		if err := RestrictDirectory(link); err == nil {
			t.Fatal("expected RestrictDirectory to reject symlinked directory")
		}
	}
	if err := RestrictFile(nil); err == nil {
		t.Fatal("expected RestrictFile to reject nil handle")
	}
	dirHandle, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirHandle.Close()
	if err := RestrictFile(dirHandle); err == nil {
		t.Fatal("expected RestrictFile to reject directory handle")
	}
}
