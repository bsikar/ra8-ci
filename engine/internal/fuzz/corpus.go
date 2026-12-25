// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package fuzz implements nightly fuzzing orchestration, persistent corpus
// synchronization, crash signature deduplication, and YouTrack bug filing.
package fuzz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	defaultMaxSeedBytes = 16 << 20
	seedFileExtension   = ".seed"
)

// SyncStats reports how many corpus seeds and bytes were transferred during a
// pull or push operation.
type SyncStats struct {
	PulledFiles       int   `json:"pulled_files"`
	PulledBytes       int64 `json:"pulled_bytes"`
	PushedFiles       int   `json:"pushed_files"`
	PushedBytes       int64 `json:"pushed_bytes"`
	SkippedDuplicates int   `json:"skipped_duplicates"`
	PrunedFiles       int   `json:"pruned_files"`
}

// CorpusStore persists fuzzing seeds across ephemeral nightly runs.
type CorpusStore interface {
	Pull(ctx context.Context, targetKey, localDir string) (SyncStats, error)
	Push(ctx context.Context, targetKey, localDir string) (SyncStats, error)
}

// LocalCorpusStore stores content-addressed seeds beneath a persistent root
// directory (such as a mounted volume or synced artifact directory).
type LocalCorpusStore struct {
	RootDir      string
	MaxSeedBytes int64
	MaxSeeds     int
}

// NewLocalCorpusStore returns a content-addressed corpus store rooted at dir.
func NewLocalCorpusStore(dir string) (*LocalCorpusStore, error) {
	cleaned := strings.TrimSpace(dir)
	if cleaned == "" {
		return nil, errors.New("corpus root directory is required")
	}
	return &LocalCorpusStore{
		RootDir:      filepath.Clean(cleaned),
		MaxSeedBytes: defaultMaxSeedBytes,
	}, nil
}

func (s *LocalCorpusStore) targetDir(targetKey string) (string, error) {
	if s == nil || strings.TrimSpace(s.RootDir) == "" {
		return "", errors.New("corpus store is not configured")
	}
	sanitized, err := sanitizeCorpusKey(targetKey)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.RootDir, sanitized), nil
}

func sanitizeCorpusKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("invalid corpus key %q", key)
	}
	var b strings.Builder
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.':
			b.WriteByte(c)
		case c == '/' || c == '\\':
			b.WriteByte('_')
		default:
			return "", fmt.Errorf("invalid character %q in corpus key %q", c, key)
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "", fmt.Errorf("invalid corpus key %q", key)
	}
	return out, nil
}

func (s *LocalCorpusStore) seedCap() int64 {
	if s != nil && s.MaxSeedBytes > 0 {
		return s.MaxSeedBytes
	}
	return defaultMaxSeedBytes
}

// Pull copies any seeds stored for targetKey into localDir without overwriting
// seeds that already exist with the same SHA-256 content digest.
func (s *LocalCorpusStore) Pull(ctx context.Context, targetKey, localDir string) (SyncStats, error) {
	if ctx != nil && ctx.Err() != nil {
		return SyncStats{}, ctx.Err()
	}
	remoteDir, err := s.targetDir(targetKey)
	if err != nil {
		return SyncStats{}, err
	}
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		return SyncStats{}, fmt.Errorf("create local corpus dir: %w", err)
	}
	entries, err := os.ReadDir(remoteDir)
	if errors.Is(err, os.ErrNotExist) {
		return SyncStats{}, nil
	}
	if err != nil {
		return SyncStats{}, fmt.Errorf("read remote corpus dir: %w", err)
	}

	existingDigests, err := collectDirDigests(localDir, s.seedCap())
	if err != nil {
		return SyncStats{}, err
	}

	var stats SyncStats
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return stats, ctx.Err()
		}
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		srcPath := filepath.Join(remoteDir, entry.Name())
		data, digest, ok, err := readSeedFile(srcPath, s.seedCap())
		if err != nil {
			return stats, err
		}
		if !ok {
			continue
		}
		if existingDigests[digest] {
			stats.SkippedDuplicates++
			continue
		}
		dstPath := filepath.Join(localDir, digest+seedFileExtension)
		if err := writeFileAtomic(dstPath, data, 0o644); err != nil {
			return stats, fmt.Errorf("write local seed %s: %w", digest, err)
		}
		existingDigests[digest] = true
		stats.PulledFiles++
		stats.PulledBytes += int64(len(data))
	}
	return stats, nil
}

// Push saves newly discovered seeds from localDir into persistent storage
// under content-addressed SHA-256 filenames, optionally pruning excess seeds.
func (s *LocalCorpusStore) Push(ctx context.Context, targetKey, localDir string) (SyncStats, error) {
	if ctx != nil && ctx.Err() != nil {
		return SyncStats{}, ctx.Err()
	}
	remoteDir, err := s.targetDir(targetKey)
	if err != nil {
		return SyncStats{}, err
	}
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		return SyncStats{}, fmt.Errorf("create remote corpus dir: %w", err)
	}

	var stats SyncStats
	err = filepath.WalkDir(localDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		data, digest, ok, err := readSeedFile(path, s.seedCap())
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		dstPath := filepath.Join(remoteDir, digest+seedFileExtension)
		if _, statErr := os.Stat(dstPath); statErr == nil {
			stats.SkippedDuplicates++
			return nil
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("stat remote seed %s: %w", digest, statErr)
		}
		if err := writeFileAtomic(dstPath, data, 0o644); err != nil {
			return fmt.Errorf("persist seed %s: %w", digest, err)
		}
		stats.PushedFiles++
		stats.PushedBytes += int64(len(data))
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return stats, nil
		}
		return stats, err
	}

	if s.MaxSeeds > 0 {
		pruned, pruneErr := pruneOldestSeeds(remoteDir, s.MaxSeeds)
		if pruneErr != nil {
			return stats, pruneErr
		}
		stats.PrunedFiles = pruned
	}
	return stats, nil
}

func collectDirDigests(dir string, maxBytes int64) (map[string]bool, error) {
	digests := make(map[string]bool)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		_, digest, ok, err := readSeedFile(path, maxBytes)
		if err != nil {
			return err
		}
		if ok {
			digests[digest] = true
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return digests, nil
	}
	return digests, err
}

func readSeedFile(path string, maxBytes int64) ([]byte, string, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, "", false, fmt.Errorf("stat seed %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() == 0 || info.Size() > maxBytes {
		return nil, "", false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", false, fmt.Errorf("open seed %s: %w", path, err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, "", false, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", false, fmt.Errorf("read seed %s: %w", path, err)
	}
	if len(data) == 0 || int64(len(data)) > maxBytes {
		return nil, "", false, nil
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), true, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-seed-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type seedMtime struct {
	path  string
	mtime int64
}

func pruneOldestSeeds(dir string, keep int) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("read corpus dir for prune: %w", err)
	}
	var seeds []seedMtime
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		seeds = append(seeds, seedMtime{
			path:  filepath.Join(dir, entry.Name()),
			mtime: info.ModTime().UnixNano(),
		})
	}
	if len(seeds) <= keep {
		return 0, nil
	}
	sort.Slice(seeds, func(i, j int) bool {
		if seeds[i].mtime != seeds[j].mtime {
			return seeds[i].mtime < seeds[j].mtime
		}
		return seeds[i].path < seeds[j].path
	})
	toRemove := len(seeds) - keep
	pruned := 0
	for i := 0; i < toRemove; i++ {
		if err := os.Remove(seeds[i].path); err == nil {
			pruned++
		}
	}
	return pruned, nil
}
