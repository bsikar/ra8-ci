// SPDX-License-Identifier: MIT

package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCatalogFile(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLoadExternalReadsBothPrefixes proves the deprecated RA8CI_* alias and the
// authoritative BENCHCI_* name both reach LoadExternal.
func TestLoadExternalReadsBothPrefixes(t *testing.T) {
	for _, envName := range []string{"RA8CI_CATALOG_FILE", "BENCHCI_CATALOG_FILE"} {
		t.Run(envName, func(t *testing.T) {
			t.Setenv("RA8CI_CATALOG_FILE", "")
			t.Setenv("BENCHCI_CATALOG_FILE", "")
			t.Setenv("RA8CI_CATALOG_SHA256", "")
			t.Setenv("BENCHCI_CATALOG_SHA256", "")
			t.Setenv(envName, writeCatalogFile(t))
			t.Setenv(strings.Replace(envName, "_FILE", "_SHA256", 1), "0000000000000000000000000000000000000000000000000000000000000001")
			if _, _, err := LoadExternal(); !errors.Is(err, ErrDigestMismatch) {
				t.Fatalf("LoadExternal() error = %v, want ErrDigestMismatch", err)
			}
		})
	}
}

// TestLoadExternalPrefersBENCHCI proves the authoritative name wins when both
// prefixes are set: the BENCHCI path is read even though the RA8CI alias names
// a readable file.
func TestLoadExternalPrefersBENCHCI(t *testing.T) {
	t.Setenv("RA8CI_CATALOG_SHA256", "")
	t.Setenv("BENCHCI_CATALOG_SHA256", "0000000000000000000000000000000000000000000000000000000000000001")
	t.Setenv("BENCHCI_CATALOG_FILE", "/nonexistent/benchci-tasks.json")
	t.Setenv("RA8CI_CATALOG_FILE", writeCatalogFile(t))
	if _, _, err := LoadExternal(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("LoadExternal() error = %v, want ErrInvalidCatalog from the BENCHCI path", err)
	}
}
