// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverLocalRejectsSymlinksAndOversizedDigest(t *testing.T) {
	outside := t.TempDir()
	outsideTasks := filepath.Join(outside, "tasks.json")
	if err := os.WriteFile(outsideTasks, []byte(`{"schema_version":1,"tasks":[]}`), 0o600); err != nil {
		t.Fatalf("write outside tasks: %v", err)
	}

	root := t.TempDir()
	dir := filepath.Join(root, ".ra8-ci")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outsideTasks, filepath.Join(dir, "tasks.json")); err != nil {
		t.Skipf("symlinks unsupported on host: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte("0000"), 0o600); err != nil {
		t.Fatalf("write sha256.txt: %v", err)
	}
	if _, _, _, err := DiscoverLocal(root); err == nil {
		t.Fatal("DiscoverLocal followed symlinked tasks.json")
	}

	// Replace tasks.json with regular file but make sha256.txt oversized (> 4 KiB).
	_ = os.Remove(filepath.Join(dir, "tasks.json"))
	if err := os.WriteFile(filepath.Join(dir, "tasks.json"), []byte(`{"schema_version":1,"tasks":[]}`), 0o600); err != nil {
		t.Fatalf("write tasks.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), bytes.Repeat([]byte("a"), 8192), 0o600); err != nil {
		t.Fatalf("write oversized sha256.txt: %v", err)
	}
	if _, _, _, err := DiscoverLocal(root); err == nil {
		t.Fatal("DiscoverLocal accepted oversized sha256.txt")
	}
}
