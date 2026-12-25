// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetryemit

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestTelemetryEmitRejectsSymlinkEscapeAndNilWriters(t *testing.T) {
	if code := Run(context.Background(), t.TempDir(), []string{"--selftest"}, nil, nil); code != 0 {
		t.Fatalf("Run --selftest with nil writers returned %d, want 0", code)
	}

	if runtime.GOOS == "windows" {
		t.Skip("symlink escape test requires unix symlinks")
	}
	root := t.TempDir()
	outside := t.TempDir()

	// Symlinked directory pointing outside checkout root.
	escapeDir := filepath.Join(root, "escape")
	if err := os.Symlink(outside, escapeDir); err != nil {
		t.Fatal(err)
	}
	if err := writeOutputWithinRoot(root, filepath.Join("escape", "pwn.json"), []byte(`{}`)); err == nil {
		t.Fatal("expected writeOutputWithinRoot to reject symlinked parent directory")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwn.json")); !os.IsNotExist(err) {
		t.Fatal("symlink escape wrote outside checkout root")
	}

	// Symlinked target file pointing outside checkout root.
	outsideFile := filepath.Join(outside, "target.json")
	if err := os.WriteFile(outsideFile, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(root, "out.json")
	if err := os.Symlink(outsideFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if err := writeOutputWithinRoot(root, "out.json", []byte("clobbered")); err == nil {
		t.Fatal("expected writeOutputWithinRoot to reject symlink destination file")
	}
	raw, err := os.ReadFile(outsideFile)
	if err != nil || string(raw) != "original" {
		t.Fatalf("outside file was modified via symlink: %q (%v)", string(raw), err)
	}
}
