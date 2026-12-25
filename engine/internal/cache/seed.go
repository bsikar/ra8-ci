// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DefaultZigSeedDir is the baked Layer-0 VM golden image Zig cache seed path.
const DefaultZigSeedDir = "/opt/ra8/zig-seed-cache"

// SeedResult reports the outcome of Layer-0 VM seed hardlinking into ZIG_GLOBAL_CACHE_DIR.
type SeedResult struct {
	SeedDir     string `json:"seed_dir"`
	CacheDir    string `json:"cache_dir"`
	Hardlinked  int    `json:"hardlinked"`
	Copied      int    `json:"copied"`
	Skipped     int    `json:"skipped"`
	MissingSeed bool   `json:"missing_seed,omitempty"`
}

// SeedZigCache populates cacheDir from a baked Layer-0 seedDir using zero-copy
// hardlinks (falling back to regular file copies across filesystems). Existing
// files in cacheDir are preserved untouched. Missing seedDir is non-fatal.
func SeedZigCache(seedDir, cacheDir string) (SeedResult, error) {
	res := SeedResult{SeedDir: strings.TrimSpace(seedDir), CacheDir: strings.TrimSpace(cacheDir)}
	if res.SeedDir == "" || res.CacheDir == "" {
		res.MissingSeed = true
		return res, nil
	}
	info, err := os.Lstat(res.SeedDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			res.MissingSeed = true
			return res, nil
		}
		return res, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		res.MissingSeed = true
		return res, nil
	}
	if err := os.MkdirAll(res.CacheDir, 0o755); err != nil {
		return res, err
	}

	err = filepath.WalkDir(res.SeedDir, func(srcPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == "tmp" || name == ".tmp" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if strings.HasSuffix(name, ".lock") || strings.HasPrefix(name, ".tmp") {
			return nil
		}
		rel, relErr := filepath.Rel(res.SeedDir, srcPath)
		if relErr != nil {
			return nil
		}
		dstPath, ok := safeArchiveTarget(res.CacheDir, filepath.ToSlash(rel))
		if !ok {
			return nil
		}
		if _, statErr := os.Lstat(dstPath); statErr == nil {
			res.Skipped++
			return nil
		}
		if mkErr := os.MkdirAll(filepath.Dir(dstPath), 0o755); mkErr != nil {
			return mkErr
		}
		if linkErr := os.Link(srcPath, dstPath); linkErr == nil {
			res.Hardlinked++
			return nil
		}
		if cpErr := copyRegularFileAtomic(srcPath, dstPath); cpErr != nil {
			return cpErr
		}
		res.Copied++
		return nil
	})
	return res, err
}

func copyRegularFileAtomic(srcPath, dstPath string) error {
	srcInfo, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".ra8-seed-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := io.Copy(tmp, src); err != nil {
		cleanup()
		return err
	}
	mode := srcInfo.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// isUnchangedFromSeed reports whether cachePath is byte-identical (or hardlinked
// to the same inode) as the corresponding file in seedDir so Layer-3 sync never
// re-uploads baked Layer-0 stdlib/compiler-rt objects.
func isUnchangedFromSeed(seedDir, relSlash, cachePath string, cacheInfo os.FileInfo) bool {
	if strings.TrimSpace(seedDir) == "" {
		return false
	}
	seedPath, ok := safeArchiveTarget(seedDir, relSlash)
	if !ok {
		return false
	}
	seedInfo, err := os.Stat(seedPath)
	if err != nil || !seedInfo.Mode().IsRegular() {
		return false
	}
	if os.SameFile(seedInfo, cacheInfo) {
		return true
	}
	if seedInfo.Size() != cacheInfo.Size() {
		return false
	}
	seedSum, err1 := fileSHA256Hex(seedPath)
	cacheSum, err2 := fileSHA256Hex(cachePath)
	return err1 == nil && err2 == nil && seedSum == cacheSum
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
