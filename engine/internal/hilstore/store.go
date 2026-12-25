// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package hilstore stores bounded, write-once HIL firmware artifacts and mints
// short-lived HMAC upload tokens bound to an active runner VM reservation.
package hilstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxFileBytes bounds one uploaded ELF or manifest file.
	defaultMaxFileBytes int64 = 64 << 20
	// DefaultMaxTotalBytes bounds aggregate HIL artifact storage before LRU eviction.
	defaultMaxTotalBytes int64 = 8 << 30
	// DefaultTTL is the retention window after a bundle's newest write.
	defaultTTL = 48 * time.Hour
)

var (
	ErrInvalid        = errors.New("hilstore: invalid argument")
	ErrNotFound       = errors.New("hilstore: artifact not found")
	ErrConflict       = errors.New("hilstore: artifact already exists with different digest")
	ErrTooLarge       = errors.New("hilstore: artifact exceeds maximum size")
	ErrDigestMismatch = errors.New("hilstore: artifact SHA-256 mismatch")

	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	boardPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	runIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	shaPattern   = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	sha256HexRe  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	namePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// Config tunes filesystem paths, file caps, aggregate quota, and retention TTL.
type Config struct {
	RootDir       string
	MaxFileBytes  int64
	MaxTotalBytes int64
	TTL           time.Duration
}

// Key addresses one artifact inside an immutable run/board/commit bundle.
type Key struct {
	Owner string
	Repo  string
	Board string
	RunID string
	SHA   string
	Name  string
}

// PutResult describes the committed artifact bytes and idempotency outcome.
type PutResult struct {
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	AlreadyExists bool   `json:"already_exists"`
}

// PruneStats summarizes expired or quota-evicted artifact bundles.
type PruneStats struct {
	RemovedBundles int
	RemovedBytes   int64
	RemainingBytes int64
}

// Store provides concurrency-safe, write-once HIL artifact storage with atomic
// per-bundle TTL and LRU quota eviction.
type Store struct {
	cfg Config
	mu  sync.Mutex
}

// New validates configuration and ensures RootDir exists as an absolute path.
func New(cfg Config) (*Store, error) {
	if strings.TrimSpace(cfg.RootDir) == "" || !filepath.IsAbs(cfg.RootDir) {
		return nil, fmt.Errorf("%w: root directory must be an absolute path", ErrInvalid)
	}
	cfg.RootDir = filepath.Clean(cfg.RootDir)
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = defaultMaxFileBytes
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = defaultMaxTotalBytes
	}
	if cfg.TTL <= 0 {
		cfg.TTL = defaultTTL
	}
	if err := os.MkdirAll(cfg.RootDir, 0o750); err != nil {
		return nil, fmt.Errorf("create hil artifact root %s: %w", cfg.RootDir, err)
	}
	info, err := os.Lstat(cfg.RootDir)
	if err != nil {
		return nil, fmt.Errorf("stat hil artifact root %s: %w", cfg.RootDir, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: hil artifact root must be a non-symlink directory", ErrInvalid)
	}
	return &Store{cfg: cfg}, nil
}

// MaxFileBytes returns the configured single-file upload ceiling.
func (s *Store) MaxFileBytes() int64 {
	return s.cfg.MaxFileBytes
}

func validSegment(value string, re *regexp.Regexp) bool {
	if value == "" || strings.Contains(value, "..") || strings.ContainsAny(value, "/\\\x00") {
		return false
	}
	return re.MatchString(value)
}

// ValidateKey checks every path segment and returns a copy with lowercase SHA.
func ValidateKey(k Key) (Key, error) {
	if !validSegment(k.Owner, ownerPattern) ||
		!validSegment(k.Repo, repoPattern) ||
		!validSegment(k.Board, boardPattern) ||
		!validSegment(k.RunID, runIDPattern) ||
		!validSegment(k.SHA, shaPattern) ||
		!validSegment(k.Name, namePattern) {
		return Key{}, fmt.Errorf("%w: malformed artifact key segment", ErrInvalid)
	}
	if strings.HasSuffix(k.Name, ".sha256") || strings.HasPrefix(k.Name, ".tmp-") {
		return Key{}, fmt.Errorf("%w: reserved artifact file name", ErrInvalid)
	}
	k.SHA = strings.ToLower(k.SHA)
	return k, nil
}

func (s *Store) bundleDir(k Key) string {
	return filepath.Join(s.cfg.RootDir, k.Owner, k.Repo, k.Board, k.RunID, k.SHA)
}

func (s *Store) artifactPath(k Key) string {
	return filepath.Join(s.bundleDir(k), k.Name)
}

func (s *Store) sidecarPath(k Key) string {
	return s.artifactPath(k) + ".sha256"
}

// Put streams r into the store, verifying optional expectedSHA256 and enforcing
// write-once immutability.
func (s *Store) Put(k Key, r io.Reader, expectedSHA256 string, now time.Time) (PutResult, error) {
	if s == nil {
		return PutResult{}, fmt.Errorf("%w: nil artifact store", ErrInvalid)
	}
	norm, err := ValidateKey(k)
	if err != nil {
		return PutResult{}, err
	}
	if expectedSHA256 != "" {
		if !sha256HexRe.MatchString(expectedSHA256) {
			return PutResult{}, fmt.Errorf("%w: expected SHA-256 must be 64 hex characters", ErrInvalid)
		}
		expectedSHA256 = strings.ToLower(expectedSHA256)
	}
	if r == nil {
		return PutResult{}, fmt.Errorf("%w: nil body reader", ErrInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	bdir := s.bundleDir(norm)
	// Stage directly in RootDir (same filesystem, outside bundle subtrees) so a
	// concurrent Prune removing an expired/evicted bundle directory can never
	// unlink an in-flight upload's temporary file before s.mu is acquired.
	tmpFile, err := os.CreateTemp(s.cfg.RootDir, ".tmp-*")
	if err != nil {
		return PutResult{}, fmt.Errorf("create staging artifact file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(r, s.cfg.MaxFileBytes+1)
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if err != nil {
		return PutResult{}, fmt.Errorf("buffer artifact payload: %w", err)
	}
	if written > s.cfg.MaxFileBytes {
		return PutResult{}, ErrTooLarge
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA256 != "" && actualSHA != expectedSHA256 {
		return PutResult{}, ErrDigestMismatch
	}
	if err := tmpFile.Chmod(0o640); err != nil {
		return PutResult{}, fmt.Errorf("chmod staged artifact: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return PutResult{}, fmt.Errorf("sync staged artifact: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return PutResult{}, fmt.Errorf("close staged artifact: %w", err)
	}

	dstPath := s.artifactPath(norm)
	sidecarPath := s.sidecarPath(norm)

	s.mu.Lock()
	defer s.mu.Unlock()

	// Re-ensure bundle directory exists in case a concurrent prune removed an empty one.
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		return PutResult{}, fmt.Errorf("ensure artifact bundle directory: %w", err)
	}
	if existingInfo, lerr := os.Lstat(dstPath); lerr == nil {
		if !existingInfo.Mode().IsRegular() {
			return PutResult{}, fmt.Errorf("%w: existing destination is not a regular file", ErrConflict)
		}
		existingSHA, err := readOrHashDigest(dstPath, sidecarPath, s.cfg.MaxFileBytes)
		if err != nil {
			return PutResult{}, fmt.Errorf("verify existing artifact digest: %w", err)
		}
		if existingSHA != actualSHA {
			return PutResult{}, ErrConflict
		}
		_ = os.Chtimes(dstPath, now, now)
		if _, serr := os.Lstat(sidecarPath); os.IsNotExist(serr) {
			_ = writeSidecar(bdir, sidecarPath, actualSHA, now)
		} else {
			_ = os.Chtimes(sidecarPath, now, now)
		}
		return PutResult{SHA256: actualSHA, SizeBytes: existingInfo.Size(), AlreadyExists: true}, nil
	} else if !os.IsNotExist(lerr) {
		return PutResult{}, fmt.Errorf("stat destination artifact: %w", lerr)
	}

	if err := writeSidecar(bdir, sidecarPath, actualSHA, now); err != nil {
		return PutResult{}, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(sidecarPath)
		return PutResult{}, fmt.Errorf("commit artifact: %w", err)
	}
	cleanupTmp = false
	_ = os.Chtimes(dstPath, now, now)

	_, _ = s.pruneLocked(now)
	return PutResult{SHA256: actualSHA, SizeBytes: written, AlreadyExists: false}, nil
}

// Get opens an immutable stored artifact and returns its opened regular file,
// byte size, lowercase SHA-256 hex digest, and modification timestamp.
func (s *Store) Get(k Key) (*os.File, int64, string, time.Time, error) {
	if s == nil {
		return nil, 0, "", time.Time{}, fmt.Errorf("%w: nil artifact store", ErrInvalid)
	}
	norm, err := ValidateKey(k)
	if err != nil {
		return nil, 0, "", time.Time{}, err
	}
	dstPath := s.artifactPath(norm)
	sidecarPath := s.sidecarPath(norm)

	s.mu.Lock()
	defer s.mu.Unlock()

	info, err := os.Lstat(dstPath)
	if os.IsNotExist(err) {
		return nil, 0, "", time.Time{}, ErrNotFound
	}
	if err != nil {
		return nil, 0, "", time.Time{}, fmt.Errorf("stat artifact: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, 0, "", time.Time{}, ErrNotFound
	}
	f, err := os.Open(dstPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, "", time.Time{}, ErrNotFound
		}
		return nil, 0, "", time.Time{}, fmt.Errorf("open artifact: %w", err)
	}
	openedInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		_ = f.Close()
		return nil, 0, "", time.Time{}, ErrNotFound
	}
	digest, derr := readOrHashDigest(dstPath, sidecarPath, s.cfg.MaxFileBytes)
	if derr != nil {
		_ = f.Close()
		return nil, 0, "", time.Time{}, fmt.Errorf("read artifact digest: %w", derr)
	}
	return f, openedInfo.Size(), digest, openedInfo.ModTime(), nil
}

// Prune removes bundles older than TTL and evicts oldest bundles until total
// bytes fall within MaxTotalBytes.
func (s *Store) Prune(now time.Time) (PruneStats, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneLocked(now)
}

type bundleEntry struct {
	path      string
	newestMod time.Time
	sizeBytes int64
}

func (s *Store) pruneLocked(now time.Time) (PruneStats, error) {
	var stats PruneStats
	bundles, err := collectBundles(s.cfg.RootDir, now)
	if err != nil {
		return stats, err
	}
	cutoff := now.Add(-s.cfg.TTL)
	var live []bundleEntry
	var totalBytes int64
	for _, b := range bundles {
		if b.newestMod.Before(cutoff) {
			if err := os.RemoveAll(b.path); err == nil {
				stats.RemovedBundles++
				stats.RemovedBytes += b.sizeBytes
			}
			continue
		}
		totalBytes += b.sizeBytes
		live = append(live, b)
	}
	if totalBytes > s.cfg.MaxTotalBytes {
		sort.Slice(live, func(i, j int) bool {
			if live[i].newestMod.Equal(live[j].newestMod) {
				return live[i].path < live[j].path
			}
			return live[i].newestMod.Before(live[j].newestMod)
		})
		for _, b := range live {
			if totalBytes <= s.cfg.MaxTotalBytes {
				break
			}
			if err := os.RemoveAll(b.path); err == nil {
				stats.RemovedBundles++
				stats.RemovedBytes += b.sizeBytes
				totalBytes -= b.sizeBytes
			}
		}
	}
	stats.RemainingBytes = totalBytes
	pruneEmptyAncestors(s.cfg.RootDir)
	return stats, nil
}

func collectBundles(root string, now time.Time) ([]bundleEntry, error) {
	var bundles []bundleEntry
	owners, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	for _, owner := range owners {
		if !owner.IsDir() {
			if strings.HasPrefix(owner.Name(), ".tmp-") {
				if info, ierr := owner.Info(); ierr == nil && info.ModTime().Before(now.Add(-time.Hour)) {
					_ = os.Remove(filepath.Join(root, owner.Name()))
				}
			}
			continue
		}
		ownerPath := filepath.Join(root, owner.Name())
		repos, _ := os.ReadDir(ownerPath)
		for _, repo := range repos {
			if !repo.IsDir() {
				continue
			}
			repoPath := filepath.Join(ownerPath, repo.Name())
			boards, _ := os.ReadDir(repoPath)
			for _, board := range boards {
				if !board.IsDir() {
					continue
				}
				boardPath := filepath.Join(repoPath, board.Name())
				runs, _ := os.ReadDir(boardPath)
				for _, run := range runs {
					if !run.IsDir() {
						continue
					}
					runPath := filepath.Join(boardPath, run.Name())
					shas, _ := os.ReadDir(runPath)
					for _, sha := range shas {
						if !sha.IsDir() {
							continue
						}
						bundlePath := filepath.Join(runPath, sha.Name())
						entries, _ := os.ReadDir(bundlePath)
						var newest time.Time
						var sizeBytes int64
						hasFiles := false
						for _, e := range entries {
							if e.IsDir() {
								continue
							}
							info, ierr := e.Info()
							if ierr != nil {
								continue
							}
							if strings.HasPrefix(e.Name(), ".tmp-") {
								if info.ModTime().Before(now.Add(-time.Hour)) {
									_ = os.Remove(filepath.Join(bundlePath, e.Name()))
								}
								continue
							}
							hasFiles = true
							sizeBytes += info.Size()
							if newest.IsZero() || info.ModTime().After(newest) {
								newest = info.ModTime()
							}
						}
						if !hasFiles {
							_ = os.Remove(bundlePath)
							continue
						}
						bundles = append(bundles, bundleEntry{
							path:      bundlePath,
							newestMod: newest,
							sizeBytes: sizeBytes,
						})
					}
				}
			}
		}
	}
	return bundles, nil
}

func pruneEmptyAncestors(root string) {
	// Remove empty directories at depths 4 down to 1 without removing root.
	removeEmptyAtDepth(root, 4)
}

func removeEmptyAtDepth(dir string, depth int) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	if depth == 0 {
		return len(entries) == 0
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		child := filepath.Join(dir, entry.Name())
		if depth == 1 {
			sub, serr := os.ReadDir(child)
			if serr == nil && len(sub) == 0 {
				_ = os.Remove(child)
			}
			continue
		}
		_ = removeEmptyAtDepth(child, depth-1)
		sub, serr := os.ReadDir(child)
		if serr == nil && len(sub) == 0 {
			_ = os.Remove(child)
		}
	}
	return false
}

func writeSidecar(bundleDir, sidecarPath, digest string, now time.Time) error {
	tmp, err := os.CreateTemp(bundleDir, ".tmp-sha-*")
	if err != nil {
		return fmt.Errorf("create digest sidecar: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(digest + "\n"); err != nil {
		return fmt.Errorf("write digest sidecar: %w", err)
	}
	if err := tmp.Chmod(0o640); err != nil {
		return fmt.Errorf("chmod digest sidecar: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close digest sidecar: %w", err)
	}
	if err := os.Rename(tmpPath, sidecarPath); err != nil {
		return fmt.Errorf("commit digest sidecar: %w", err)
	}
	cleanup = false
	_ = os.Chtimes(sidecarPath, now, now)
	return nil
}

const maxSidecarBytes = 256

func readBoundedSidecar(sidecarPath string) (string, bool) {
	info, err := os.Lstat(sidecarPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSidecarBytes {
		return "", false
	}
	f, err := os.Open(sidecarPath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSidecarBytes+1))
	if err != nil || len(raw) > maxSidecarBytes {
		return "", false
	}
	trimmed := strings.TrimSpace(string(raw))
	if !sha256HexRe.MatchString(trimmed) {
		return "", false
	}
	return strings.ToLower(trimmed), true
}

func readOrHashDigest(dstPath, sidecarPath string, maxFileBytes int64) (string, error) {
	if digest, ok := readBoundedSidecar(sidecarPath); ok {
		return digest, nil
	}
	info, err := os.Lstat(dstPath)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: artifact is not a regular file", ErrInvalid)
	}
	if maxFileBytes > 0 && info.Size() > maxFileBytes {
		return "", ErrTooLarge
	}
	f, err := os.Open(dstPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return "", fmt.Errorf("%w: artifact changed or is not a regular file", ErrInvalid)
	}
	h := sha256.New()
	var src io.Reader = f
	if maxFileBytes > 0 {
		src = io.LimitReader(f, maxFileBytes+1)
	}
	n, err := io.Copy(h, src)
	if err != nil {
		return "", err
	}
	if maxFileBytes > 0 && n > maxFileBytes {
		return "", ErrTooLarge
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
