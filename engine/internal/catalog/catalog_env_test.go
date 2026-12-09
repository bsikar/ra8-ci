// SPDX-License-Identifier: MIT

package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeCatalogFile(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadExternalReadsRA8CIPrefix(t *testing.T) {
	t.Setenv("RA8_CI_CATALOG_FILE", writeCatalogFile(t))
	t.Setenv("RA8_CI_CATALOG_SHA256", "0000000000000000000000000000000000000000000000000000000000000001")
	if _, _, err := LoadExternal(); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("LoadExternal() error = %v, want ErrDigestMismatch", err)
	}

	t.Setenv("RA8_CI_CATALOG_FILE", "/nonexistent/ra8-ci-tasks.json")
	if _, _, err := LoadExternal(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("LoadExternal() error = %v, want ErrInvalidCatalog for missing file", err)
	}
}
