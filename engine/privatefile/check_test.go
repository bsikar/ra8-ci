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
}

func TestRestrictFile(t *testing.T) {
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, ".private-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := RestrictFile(f); err != nil {
		t.Fatalf("RestrictFile failed: %v", err)
	}
	if err := CheckFile(f); err != nil {
		t.Fatalf("CheckFile failed after RestrictFile: %v", err)
	}
	if err := Check(f.Name()); err != nil {
		t.Fatalf("Check failed after RestrictFile: %v", err)
	}
	if _, err := f.WriteString("ok\n"); err != nil {
		t.Fatalf("WriteString after RestrictFile failed: %v", err)
	}
	if err := RestrictFile(nil); err == nil {
		t.Fatal("expected RestrictFile(nil) to fail")
	}
}
