// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var localCatalogLocations = [][2]string{
	{filepath.Join(".ra8-ci", "tasks.json"), filepath.Join(".ra8-ci", "sha256.txt")},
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
// under <checkoutRoot>/.ra8-ci/ or <checkoutRoot>/catalog/.
func DiscoverLocal(checkoutRoot string) (string, string, *Catalog, error) {
	if strings.TrimSpace(checkoutRoot) == "" || !filepath.IsAbs(checkoutRoot) {
		return "", "", nil, fmt.Errorf("%w: checkout root must be an absolute path", ErrInvalidCatalog)
	}
	for _, pair := range localCatalogLocations {
		tasksPath := filepath.Join(checkoutRoot, pair[0])
		const maxCatalogBytes = 1 << 20
		const maxDigestBytes = 4 << 10
		raw, err := readRegularBoundedFile(tasksPath, maxCatalogBytes)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", "", nil, fmt.Errorf("%w: %s must be a non-symlink regular file of at most 1 MiB: %v", ErrInvalidCatalog, tasksPath, err)
		}
		shaPath := filepath.Join(checkoutRoot, pair[1])
		digestBytes, err := readRegularBoundedFile(shaPath, maxDigestBytes)
		if err != nil {
			return "", "", nil, fmt.Errorf("%w: local catalog %s requires non-symlink pinned digest file %s", ErrInvalidCatalog, tasksPath, shaPath)
		}
		digest := strings.TrimSpace(string(digestBytes))
		cat, err := Parse(raw, digest)
		if err != nil {
			return "", "", nil, err
		}
		return tasksPath, digest, cat, nil
	}
	return "", "", nil, fmt.Errorf("%w: configure RA8_CI_CATALOG_FILE and RA8_CI_CATALOG_SHA256, or create .ra8-ci/tasks.json and .ra8-ci/sha256.txt via 'ra8-ci init'", ErrInvalidCatalog)
}

func readRegularBoundedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d byte limit", path, maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%s changed during open or is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d byte limit", path, maxBytes)
	}
	return data, nil
}
