// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleLocalCatalogJSON = `{
  "schema_version": 1,
  "tasks": [
    {
      "name": "smoke",
      "version": 1,
      "tier": "required",
      "scope": "safe-local-read-only",
      "os": ["linux"],
      "capabilities": [],
      "args_schema": {"positional": [], "flags": []},
      "deadline_seconds": 60,
      "board_policy": "none",
      "steps": [
        {"name": "newline", "program": "ra8ci:final-newline", "args": ["--selftest"]}
      ],
      "outputs": [],
      "retry": {"max_attempts": 1},
      "resource_hints": {}
    }
  ]
}
`

func TestDiscoverLocalPrecedenceAndStrictVerification(t *testing.T) {
	root := t.TempDir()
	digest, err := CanonicalDigest([]byte(sampleLocalCatalogJSON))
	if err != nil {
		t.Fatalf("CanonicalDigest: %v", err)
	}

	if _, _, _, err := DiscoverLocal(root); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("empty root DiscoverLocal error = %v, want ErrInvalidCatalog", err)
	}

	// catalog/tasks.json resolves when .benchci/ is absent.
	legacyDir := filepath.Join(root, "catalog")
	if err := os.MkdirAll(legacyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "tasks.json"), []byte(sampleLocalCatalogJSON), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := DiscoverLocal(root); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("missing sha256.txt error = %v, want ErrInvalidCatalog", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "sha256.txt"), []byte(digest+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	path, gotDigest, cat, err := DiscoverLocal(root)
	if err != nil || path != filepath.Join(legacyDir, "tasks.json") || gotDigest != digest || cat == nil {
		t.Fatalf("legacy DiscoverLocal = (%q, %q, %v, %v)", path, gotDigest, cat, err)
	}

	// .benchci/ takes precedence over catalog/ and still fails closed on bad digest.
	benchciDir := filepath.Join(root, ".benchci")
	if err := os.MkdirAll(benchciDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(benchciDir, "tasks.json"), []byte(sampleLocalCatalogJSON), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(benchciDir, "sha256.txt"), []byte(strings.Repeat("0", 64)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := DiscoverLocal(root); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered sha256.txt error = %v, want ErrDigestMismatch", err)
	}
	if err := os.WriteFile(filepath.Join(benchciDir, "sha256.txt"), []byte(digest+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	path, _, _, err = DiscoverLocal(root)
	if err != nil || path != filepath.Join(benchciDir, "tasks.json") {
		t.Fatalf(".benchci precedence DiscoverLocal = (%q, %v)", path, err)
	}
}
