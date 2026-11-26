// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExpandOutputGlob(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"examples/ra8p1/build/ra8p1.elf", "examples/ek/build/ek.elf"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(path)), []byte(path), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	collector := &ArtifactCollector{root: root}
	matches, err := collector.expandOutput("examples/*/build/*.elf")
	if err != nil {
		t.Fatalf("expandOutput: %v", err)
	}
	want := []string{"examples/ek/build/ek.elf", "examples/ra8p1/build/ra8p1.elf"}
	if len(matches) != len(want) {
		t.Fatalf("expandOutput matched %v, want %v", matches, want)
	}
	for index, match := range matches {
		if match != want[index] {
			t.Fatalf("expandOutput[%d] = %q, want %q", index, match, want[index])
		}
	}
	plain, err := collector.expandOutput("examples/ra8p1/build/ra8p1.elf")
	if err != nil || len(plain) != 1 || plain[0] != "examples/ra8p1/build/ra8p1.elf" {
		t.Fatalf("plain expandOutput = %v, %v", plain, err)
	}
	empty, err := collector.expandOutput("examples/*/build/none.elf")
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty glob = %v, %v, want no error and no matches", empty, err)
	}
	if _, err := collector.expandOutput("examples/../escape.elf"); err == nil {
		t.Fatal("traversal glob was accepted")
	}
}
