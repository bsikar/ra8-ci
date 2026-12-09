// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var localCatalogLocations = [][2]string{
	{filepath.Join(".benchci", "tasks.json"), filepath.Join(".benchci", "sha256.txt")},
	{filepath.Join("catalog", "tasks.json"), filepath.Join("catalog", "sha256.txt")},
}

// CanonicalDigest returns the lowercase SHA-256 hex digest of a catalog's
// canonical JSON encoding, validating schema and task structure along the way.
func CanonicalDigest(raw []byte) (string, error) {
	canonical, err := CanonicalJSON(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	digest := hex.EncodeToString(sum[:])
	if _, err := Parse(raw, digest); err != nil {
		return "", err
	}
	return digest, nil
}

// DiscoverLocal finds and digest-verifies a repository-local catalog pinned
// under <checkoutRoot>/.benchci/ or <checkoutRoot>/catalog/.
func DiscoverLocal(checkoutRoot string) (string, string, *Catalog, error) {
	if strings.TrimSpace(checkoutRoot) == "" || !filepath.IsAbs(checkoutRoot) {
		return "", "", nil, fmt.Errorf("%w: checkout root must be an absolute path", ErrInvalidCatalog)
	}
	for _, pair := range localCatalogLocations {
		tasksPath := filepath.Join(checkoutRoot, pair[0])
		info, err := os.Stat(tasksPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", "", nil, fmt.Errorf("%w: cannot stat %s", ErrInvalidCatalog, tasksPath)
		}
		const maxBytes = 1 << 20
		if !info.Mode().IsRegular() || info.Size() > maxBytes {
			return "", "", nil, fmt.Errorf("%w: %s must be a regular file of at most 1 MiB", ErrInvalidCatalog, tasksPath)
		}
		shaPath := filepath.Join(checkoutRoot, pair[1])
		digestBytes, err := os.ReadFile(shaPath)
		if err != nil {
			return "", "", nil, fmt.Errorf("%w: local catalog %s requires pinned digest file %s", ErrInvalidCatalog, tasksPath, shaPath)
		}
		digest := strings.TrimSpace(string(digestBytes))
		raw, err := os.ReadFile(tasksPath)
		if err != nil {
			return "", "", nil, fmt.Errorf("%w: cannot read %s", ErrInvalidCatalog, tasksPath)
		}
		cat, err := Parse(raw, digest)
		if err != nil {
			return "", "", nil, err
		}
		return tasksPath, digest, cat, nil
	}
	return "", "", nil, fmt.Errorf("%w: configure BENCHCI_CATALOG_FILE and BENCHCI_CATALOG_SHA256, or create .benchci/tasks.json and .benchci/sha256.txt via 'benchci init'", ErrInvalidCatalog)
}
