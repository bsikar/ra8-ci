// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

var (
	segmentPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	sha256HexPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	manifestKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)
)

type blobEntry struct {
	id           string
	repo         string
	sha256       string
	backendKey   string
	metaKey      string
	sizeBytes    int64
	lastAccessed time.Time
	elem         *list.Element
}

type repoStats struct {
	hits            uint64
	misses          uint64
	puts            uint64
	evictions       uint64
	corruptObjects  uint64
	bytesDownloaded uint64
	bytesUploaded   uint64
	storedBytes     int64
	objectCount     int
}

type tempFileReadCloser struct {
	file *os.File
	path string
}

func (t *tempFileReadCloser) Read(p []byte) (int, error) {
	return t.file.Read(p)
}

func (t *tempFileReadCloser) Close() error {
	closeErr := t.file.Close()
	removeErr := os.Remove(t.path)
	if closeErr != nil {
		return closeErr
	}
	return removeErr
}

// Store provides concurrency-safe, per-repo-isolated content-addressed storage
// with SHA-256 verification and bounded LRU eviction.
type Store struct {
	cfg     Config
	backend ObjectBackend
	now     func() time.Time

	keyLocksMu sync.Mutex
	keyLocks   map[string]*keyLockEntry

	mu                   sync.Mutex
	lru                  *list.List
	entries              map[string]*blobEntry
	repos                map[string]*repoStats
	pendingDanglingRepos map[string]map[string]bool
	pendingDeleteKeys    map[string]struct{}

	totalBytes      int64
	hits            uint64
	misses          uint64
	puts            uint64
	evictions       uint64
	corruptObjects  uint64
	bytesDownloaded uint64
	bytesUploaded   uint64
}

// NewStore initializes a Store with the configured backend (local, s3, or azure-blob)
// and indexes any pre-existing objects for bounded LRU accounting.
func NewStore(ctx context.Context, cfg Config) (*Store, error) {
	backend, err := openBackend(cfg)
	if err != nil {
		return nil, err
	}
	return newStoreWithBackend(ctx, cfg, backend)
}

func openBackend(cfg Config) (ObjectBackend, error) {
	kind := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if kind == "" {
		kind = "local"
	}
	switch kind {
	case "local":
		return newLocalBackend(cfg.RootDir)
	case "s3":
		return newS3Backend(cfg.S3)
	case "azure-blob":
		return newAzureBlobBackend(cfg.AzureBlob)
	default:
		return nil, fmt.Errorf("%w: unsupported backend %q", errInvalid, cfg.Backend)
	}
}

// newStoreWithBackend creates a Store backed by an explicit ObjectBackend.
func newStoreWithBackend(ctx context.Context, cfg Config, backend ObjectBackend) (*Store, error) {
	if backend == nil {
		return nil, fmt.Errorf("%w: backend is required", errInvalid)
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if cfg.MaxObjectBytes <= 0 {
		cfg.MaxObjectBytes = DefaultMaxObjectBytes
	}
	if cfg.MaxRepoBytes < 0 {
		return nil, fmt.Errorf("%w: max_repo_bytes must be >= 0", errInvalid)
	}
	if cfg.TTL < 0 {
		return nil, fmt.Errorf("%w: ttl must be >= 0", errInvalid)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	s := &Store{
		cfg:                  cfg,
		backend:              backend,
		now:                  nowFn,
		keyLocks:             make(map[string]*keyLockEntry),
		lru:                  list.New(),
		entries:              make(map[string]*blobEntry),
		repos:                make(map[string]*repoStats),
		pendingDanglingRepos: make(map[string]map[string]bool),
		pendingDeleteKeys:    make(map[string]struct{}),
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.rebuildIndex(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// MaxObjectBytes returns the single-object upload ceiling.
func (s *Store) MaxObjectBytes() int64 {
	return s.cfg.MaxObjectBytes
}

// validateRepo validates owner and repo segments and returns "owner/repo".
func validateRepo(owner, repo string) (string, error) {
	if !segmentPattern.MatchString(owner) || !segmentPattern.MatchString(repo) ||
		strings.Contains(owner, "..") || strings.Contains(repo, "..") {
		return "", fmt.Errorf("%w: invalid owner/repo", errInvalid)
	}
	return owner + "/" + repo, nil
}

// validateDigest validates and normalizes a 64-char lowercase SHA-256 hex string.
func validateDigest(shaHex string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(shaHex))
	if !sha256HexPattern.MatchString(norm) {
		return "", fmt.Errorf("%w: invalid sha256 digest", errInvalid)
	}
	return norm, nil
}

// validateManifestKey validates a logical manifest key.
func validateManifestKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if !manifestKeyPattern.MatchString(trimmed) || strings.Contains(trimmed, "..") || strings.HasPrefix(trimmed, ".") {
		return "", fmt.Errorf("%w: invalid manifest key", errInvalid)
	}
	return trimmed, nil
}

func blobBackendKey(owner, repo, shaHex string) string {
	return fmt.Sprintf("repos/%s/%s/blobs/%s/%s", owner, repo, shaHex[:2], shaHex)
}

func manifestBackendKey(owner, repo, key string) string {
	return fmt.Sprintf("repos/%s/%s/manifests/%s.json", owner, repo, key)
}

func parseBlobBackendKey(key string) (repoSlug, shaHex string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(key, "/"), "/")
	if len(parts) != 6 || parts[0] != "repos" || parts[3] != "blobs" {
		return "", "", false
	}
	slug, err := validateRepo(parts[1], parts[2])
	if err != nil {
		return "", "", false
	}
	digest, err := validateDigest(parts[5])
	if err != nil || parts[4] != digest[:2] {
		return "", "", false
	}
	return slug, digest, true
}

func (s *Store) repoStatsLocked(repo string) *repoStats {
	rs := s.repos[repo]
	if rs == nil {
		rs = &repoStats{}
		s.repos[repo] = rs
	}
	return rs
}

func (s *Store) rebuildIndex(ctx context.Context) error {
	var items []ObjectInfo
	for _, prefix := range []string{"repos/", "shared/"} {
		listed, err := s.backend.List(ctx, prefix)
		if err != nil {
			return fmt.Errorf("list cache backend (%s): %w", prefix, err)
		}
		items = append(items, listed...)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ModifiedAt.Equal(items[j].ModifiedAt) {
			return items[i].Key < items[j].Key
		}
		return items[i].ModifiedAt.After(items[j].ModifiedAt)
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range items {
		repoSlug, id, metaKey, ok := parseIndexedObjectKey(item.Key)
		if !ok {
			continue
		}
		if _, dup := s.entries[id]; dup {
			continue
		}
		shaHex := filepath.Base(item.Key)
		entry := &blobEntry{
			id:           id,
			repo:         repoSlug,
			sha256:       shaHex,
			backendKey:   item.Key,
			metaKey:      metaKey,
			sizeBytes:    item.SizeBytes,
			lastAccessed: item.ModifiedAt.UTC(),
		}
		entry.elem = s.lru.PushBack(entry)
		s.entries[id] = entry
		s.totalBytes += item.SizeBytes
		rs := s.repoStatsLocked(repoSlug)
		rs.storedBytes += item.SizeBytes
		rs.objectCount++
	}
	return nil
}

// PutBlob streams r, verifies its SHA-256 equals expectedSHA, persists it under
// owner/repo, and enforces bounded LRU quotas.
func (s *Store) PutBlob(ctx context.Context, owner, repo, expectedSHA string, r io.Reader) (PutResult, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return PutResult{}, err
	}
	shaHex, err := validateDigest(expectedSHA)
	if err != nil {
		return PutResult{}, err
	}
	tmp, err := s.stageTempFile("ra8-cache-put-*")
	if err != nil {
		return PutResult{}, err
	}
	tmpPath := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	limited := io.LimitReader(r, s.cfg.MaxObjectBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if copyErr != nil {
		cleanupTmp()
		return PutResult{}, copyErr
	}
	if n > s.cfg.MaxObjectBytes {
		cleanupTmp()
		return PutResult{}, errTooLarge
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if gotSHA != shaHex {
		cleanupTmp()
		return PutResult{}, fmt.Errorf("%w: got %s want %s", errDigestMismatch, gotSHA, shaHex)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanupTmp()
		return PutResult{}, err
	}

	id := repoSlug + "/" + shaHex
	bKey := blobBackendKey(owner, repo, shaHex)
	now := s.now().UTC()

	s.mu.Lock()
	existing := s.entries[id]
	s.mu.Unlock()
	if existing != nil {
		_, headFound, headErr := s.backend.Head(ctx, bKey)
		if headErr == nil && headFound {
			_ = s.backend.Touch(ctx, bKey, now)
			cleanupTmp()
			s.touchIndexedEntry(id, now)
			return PutResult{SHA256: shaHex, SizeBytes: n, AlreadyExists: true}, nil
		}
	}

	if lb, ok := s.backend.(*localBackend); ok {
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return PutResult{}, err
		}
		if err := lb.PutFile(ctx, bKey, tmpPath); err != nil {
			_ = os.Remove(tmpPath)
			return PutResult{}, err
		}
	} else {
		if err := s.backend.Put(ctx, bKey, tmp, n, shaHex); err != nil {
			cleanupTmp()
			return PutResult{}, err
		}
		cleanupTmp()
	}

	evictedCount, evictedBytes := s.recordPutAndEvict(ctx, repoSlug, id, bKey, "", shaHex, n, now)
	return PutResult{
		SHA256:        shaHex,
		SizeBytes:     n,
		AlreadyExists: false,
		EvictedCount:  evictedCount,
		EvictedBytes:  evictedBytes,
	}, nil
}

// GetBlob retrieves a stored blob, verifies its SHA-256 integrity, updates LRU
// access time, and records cache hit/miss/corrupt metrics.
func (s *Store) GetBlob(ctx context.Context, owner, repo, expectedSHA string) (io.ReadCloser, int64, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return nil, 0, err
	}
	shaHex, err := validateDigest(expectedSHA)
	if err != nil {
		return nil, 0, err
	}
	bKey := blobBackendKey(owner, repo, shaHex)
	id := repoSlug + "/" + shaHex

	rc, _, err := s.backend.Get(ctx, bKey)
	if err != nil {
		if errors.Is(err, errNotFound) {
			s.recordMiss(repoSlug, id)
			return nil, 0, errNotFound
		}
		return nil, 0, err
	}
	if f, ok := rc.(*os.File); ok {
		hasher := sha256.New()
		n, copyErr := io.Copy(hasher, io.LimitReader(f, s.cfg.MaxObjectBytes+1))
		if copyErr != nil {
			_ = f.Close()
			return nil, 0, copyErr
		}
		if n > s.cfg.MaxObjectBytes || hex.EncodeToString(hasher.Sum(nil)) != shaHex {
			_ = f.Close()
			_ = s.backend.Delete(ctx, bKey)
			s.recordCorrupt(repoSlug, id)
			return nil, 0, errCorruptObject
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, 0, err
		}
		now := s.now().UTC()
		_ = s.backend.Touch(ctx, bKey, now)
		s.recordHitWithMeta(repoSlug, id, bKey, "", shaHex, n, now)
		return f, n, nil
	}
	defer rc.Close()

	tmp, err := s.stageTempFile("ra8-cache-get-*")
	if err != nil {
		return nil, 0, err
	}
	tmpPath := tmp.Name()
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(rc, s.cfg.MaxObjectBytes+1))
	if copyErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, 0, copyErr
	}
	if n > s.cfg.MaxObjectBytes || hex.EncodeToString(hasher.Sum(nil)) != shaHex {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		_ = s.backend.Delete(ctx, bKey)
		s.recordCorrupt(repoSlug, id)
		return nil, 0, errCorruptObject
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, 0, err
	}

	now := s.now().UTC()
	_ = s.backend.Touch(ctx, bKey, now)
	s.recordHitWithMeta(repoSlug, id, bKey, "", shaHex, n, now)
	return &tempFileReadCloser{file: tmp, path: tmpPath}, n, nil
}

// HeadBlob reports whether a blob exists in owner/repo without streaming its body.
func (s *Store) HeadBlob(ctx context.Context, owner, repo, expectedSHA string) (int64, bool, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return 0, false, err
	}
	shaHex, err := validateDigest(expectedSHA)
	if err != nil {
		return 0, false, err
	}
	bKey := blobBackendKey(owner, repo, shaHex)
	info, ok, err := s.backend.Head(ctx, bKey)
	if err != nil || !ok {
		return 0, ok, err
	}
	now := s.now().UTC()
	_ = s.backend.Touch(ctx, bKey, now)
	s.touchIndexedEntry(repoSlug+"/"+shaHex, now)
	return info.SizeBytes, true, nil
}

// PutManifest stores a repository-scoped logical cache manifest pointing either
// to a single tarball blob (SchemaVersion == 1) or a Layer-3 CAS delta set
// (SchemaVersion == 2).
func (s *Store) PutManifest(ctx context.Context, owner, repo, key string, m Manifest) (Manifest, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return Manifest{}, err
	}
	validKey, err := validateManifestKey(key)
	if err != nil {
		return Manifest{}, err
	}

	now := s.now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	m.Key = validKey
	m.Repository = repoSlug
	m.UpdatedAt = now

	isDelta := m.SchemaVersion == ManifestSchemaDelta || len(m.Entries) > 0 || len(m.Objects) > 0 || len(m.Packages) > 0
	if isDelta {
		digests, totalBytes, err := validateDeltaManifestEntries(&m)
		if err != nil {
			return Manifest{}, err
		}
		for _, d := range digests {
			_, ok, err := s.HeadBlob(ctx, owner, repo, d)
			if err != nil {
				return Manifest{}, err
			}
			if !ok {
				return Manifest{}, fmt.Errorf("%w: referenced delta blob %s not found in repository %s", errNotFound, d, repoSlug)
			}
		}
		m.SchemaVersion = ManifestSchemaDelta
		if m.Format == "" {
			m.Format = DeltaFormatZstdV1
		}
		if m.SizeBytes <= 0 {
			m.SizeBytes = totalBytes
		}
		if m.BlobSHA256 != "" {
			norm, err := validateDigest(m.BlobSHA256)
			if err != nil {
				return Manifest{}, err
			}
			m.BlobSHA256 = norm
		}
	} else {
		blobSHA, err := validateDigest(m.BlobSHA256)
		if err != nil {
			return Manifest{}, err
		}
		size, ok, err := s.HeadBlob(ctx, owner, repo, blobSHA)
		if err != nil {
			return Manifest{}, err
		}
		if !ok {
			return Manifest{}, fmt.Errorf("%w: referenced blob %s not found in repository %s", errNotFound, blobSHA, repoSlug)
		}
		m.SchemaVersion = ManifestSchemaV1
		m.BlobSHA256 = blobSHA
		m.SizeBytes = size
	}

	raw, err := json.Marshal(m)
	if err != nil {
		return Manifest{}, err
	}
	mKey := manifestBackendKey(owner, repo, validKey)
	if err := s.backend.Put(ctx, mKey, bytes.NewReader(raw), int64(len(raw)), sha256HexBytes(raw)); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// GetManifest retrieves a repository-scoped logical cache manifest (v1 or v2).
func (s *Store) GetManifest(ctx context.Context, owner, repo, key string) (Manifest, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return Manifest{}, err
	}
	validKey, err := validateManifestKey(key)
	if err != nil {
		return Manifest{}, err
	}
	mKey := manifestBackendKey(owner, repo, validKey)
	rc, _, err := s.backend.Get(ctx, mKey)
	if err != nil {
		if errors.Is(err, errNotFound) {
			s.recordManifestMiss(repoSlug)
			return Manifest{}, errNotFound
		}
		return Manifest{}, err
	}
	defer rc.Close()

	raw, err := io.ReadAll(io.LimitReader(rc, 8<<20))
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		s.recordManifestMiss(repoSlug)
		return Manifest{}, errCorruptObject
	}
	if m.Repository != repoSlug {
		s.recordManifestMiss(repoSlug)
		return Manifest{}, errCorruptObject
	}
	if m.SchemaVersion == ManifestSchemaDelta {
		if _, _, err := validateDeltaManifestEntries(&m); err != nil {
			s.recordManifestMiss(repoSlug)
			return Manifest{}, errCorruptObject
		}
		return m, nil
	}
	if !sha256HexPattern.MatchString(m.BlobSHA256) {
		s.recordManifestMiss(repoSlug)
		return Manifest{}, errCorruptObject
	}
	return m, nil
}

// DeleteManifest deletes a repository-scoped logical cache manifest.
func (s *Store) DeleteManifest(ctx context.Context, owner, repo, key string) error {
	if _, err := validateRepo(owner, repo); err != nil {
		return err
	}
	validKey, err := validateManifestKey(key)
	if err != nil {
		return err
	}
	return s.backend.Delete(ctx, manifestBackendKey(owner, repo, validKey))
}

func (s *Store) recordMiss(repoSlug, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.misses++
	rs := s.repoStatsLocked(repoSlug)
	rs.misses++
	if e := s.entries[id]; e != nil {
		s.removeEntryLocked(e, false)
	}
}

func (s *Store) recordManifestMiss(repoSlug string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.misses++
	s.repoStatsLocked(repoSlug).misses++
}

func (s *Store) recordCorrupt(repoSlug, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.corruptObjects++
	s.misses++
	rs := s.repoStatsLocked(repoSlug)
	rs.corruptObjects++
	rs.misses++
	if e := s.entries[id]; e != nil {
		s.removeEntryLocked(e, false)
	}
}

func (s *Store) removeEntryLocked(e *blobEntry, countEviction bool) {
	s.lru.Remove(e.elem)
	delete(s.entries, e.id)
	s.totalBytes -= e.sizeBytes
	if s.totalBytes < 0 {
		s.totalBytes = 0
	}
	rs := s.repoStatsLocked(e.repo)
	rs.storedBytes -= e.sizeBytes
	if rs.storedBytes < 0 {
		rs.storedBytes = 0
	}
	if rs.objectCount > 0 {
		rs.objectCount--
	}
	if countEviction {
		s.evictions++
		rs.evictions++
	}
}

func (s *Store) planEvictionsLocked(repoSlug, protectID string) []*blobEntry {
	var victims []*blobEntry
	if s.cfg.MaxRepoBytes > 0 && repoSlug != "" {
		rs := s.repoStatsLocked(repoSlug)
		for rs.storedBytes > s.cfg.MaxRepoBytes {
			victim := s.oldestEntryLocked(repoSlug, protectID)
			if victim == nil {
				break
			}
			s.removeEntryLocked(victim, true)
			victims = append(victims, victim)
		}
	}
	for s.totalBytes > s.cfg.MaxTotalBytes {
		victim := s.oldestEntryLocked("", protectID)
		if victim == nil {
			break
		}
		s.removeEntryLocked(victim, true)
		victims = append(victims, victim)
	}
	return victims
}

func (s *Store) oldestEntryLocked(onlyRepo, protectID string) *blobEntry {
	for el := s.lru.Back(); el != nil; el = el.Prev() {
		e := el.Value.(*blobEntry)
		if e.id == protectID {
			continue
		}
		if onlyRepo != "" && e.repo != onlyRepo {
			continue
		}
		return e
	}
	return nil
}

func (s *Store) stageTempFile(pattern string) (*os.File, error) {
	dir := ""
	if strings.TrimSpace(s.cfg.RootDir) != "" {
		dir = filepath.Join(filepath.Clean(s.cfg.RootDir), ".tmp")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	return os.CreateTemp(dir, pattern)
}

func (s *Store) executeEvictions(ctx context.Context, victims []*blobEntry, pruneManifestsNow bool) (int, int64) {
	s.retryPendingDeletes(ctx)
	var count int
	var bytesRemoved int64
	evictedByRepo := make(map[string]map[string]bool)
	for _, v := range victims {
		blobErr := s.backend.Delete(ctx, v.backendKey)
		if blobErr != nil && !errors.Is(blobErr, errNotFound) {
			s.queuePendingDelete(v.backendKey)
		}
		if v.metaKey != "" {
			if metaErr := s.backend.Delete(ctx, v.metaKey); metaErr != nil && !errors.Is(metaErr, errNotFound) {
				s.queuePendingDelete(v.metaKey)
			}
		}
		if blobErr == nil || errors.Is(blobErr, errNotFound) {
			count++
			bytesRemoved += v.sizeBytes
		}
		if v.repo != sharedPkgRepoKey {
			set := evictedByRepo[v.repo]
			if set == nil {
				set = make(map[string]bool)
				evictedByRepo[v.repo] = set
			}
			set[v.sha256] = true
		}
	}
	if !pruneManifestsNow {
		if len(evictedByRepo) > 0 {
			s.mu.Lock()
			for repoSlug, shas := range evictedByRepo {
				dst := s.pendingDanglingRepos[repoSlug]
				if dst == nil {
					dst = make(map[string]bool, len(shas))
					s.pendingDanglingRepos[repoSlug] = dst
				}
				for sha := range shas {
					dst[sha] = true
				}
			}
			s.mu.Unlock()
		}
		return count, bytesRemoved
	}
	s.mu.Lock()
	for repoSlug, shas := range s.pendingDanglingRepos {
		dst := evictedByRepo[repoSlug]
		if dst == nil {
			dst = make(map[string]bool, len(shas))
			evictedByRepo[repoSlug] = dst
		}
		for sha := range shas {
			dst[sha] = true
		}
	}
	clear(s.pendingDanglingRepos)
	s.mu.Unlock()
	if len(evictedByRepo) > 0 {
		s.pruneDanglingManifests(ctx, evictedByRepo)
	}
	return count, bytesRemoved
}

func manifestReferencesEvicted(m Manifest, evicted map[string]bool) bool {
	if m.SchemaVersion == ManifestSchemaDelta {
		for digest := range m.Objects {
			if evicted[digest] {
				return true
			}
		}
		for _, e := range m.Entries {
			if evicted[e.BlobSHA256] {
				return true
			}
		}
		return false
	}
	return evicted[m.BlobSHA256]
}

func (s *Store) pruneDanglingManifests(ctx context.Context, evictedByRepo map[string]map[string]bool) int {
	removed := 0
	for repoSlug, shas := range evictedByRepo {
		prefix := fmt.Sprintf("repos/%s/manifests/", repoSlug)
		items, err := s.backend.List(ctx, prefix)
		if err != nil {
			continue
		}
		for _, item := range items {
			rc, _, getErr := s.backend.Get(ctx, item.Key)
			if getErr != nil {
				continue
			}
			raw, readErr := io.ReadAll(io.LimitReader(rc, 8<<20))
			_ = rc.Close()
			if readErr != nil {
				continue
			}
			var m Manifest
			if json.Unmarshal(raw, &m) == nil && manifestReferencesEvicted(m, shas) {
				if s.backend.Delete(ctx, item.Key) == nil {
					removed++
				}
			}
		}
	}
	return removed
}

// Prune enforces TTL expiration and bounded LRU storage quotas.
func (s *Store) Prune(ctx context.Context, now time.Time) (PruneStats, error) {
	if now.IsZero() {
		now = s.now().UTC()
	}
	var victims []*blobEntry
	s.mu.Lock()
	if s.cfg.TTL > 0 {
		cutoff := now.Add(-s.cfg.TTL)
		for el := s.lru.Back(); el != nil; {
			prev := el.Prev()
			e := el.Value.(*blobEntry)
			if e.lastAccessed.Before(cutoff) {
				s.removeEntryLocked(e, true)
				victims = append(victims, e)
			}
			el = prev
		}
	}
	if s.cfg.MaxRepoBytes > 0 {
		for repoSlug := range s.repos {
			victims = append(victims, s.planEvictionsLocked(repoSlug, "")...)
		}
	} else {
		victims = append(victims, s.planEvictionsLocked("", "")...)
	}
	s.mu.Unlock()

	removedObjs, removedBytes := s.executeEvictions(ctx, victims, true)

	s.mu.Lock()
	remaining := s.totalBytes
	s.mu.Unlock()
	return PruneStats{
		RemovedObjects: removedObjs,
		RemovedBytes:   removedBytes,
		RemainingBytes: remaining,
	}, nil
}

// Metrics returns a point-in-time snapshot of cache hit-rate, bandwidth, and storage.
func (s *Store) Metrics() MetricsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := MetricsSnapshot{
		Enabled:            true,
		Backend:            s.backend.Name(),
		Status:             "ok",
		Hits:               s.hits,
		Misses:             s.misses,
		HitRatePercent:     calcHitRate(s.hits, s.misses),
		Puts:               s.puts,
		Evictions:          s.evictions,
		CorruptObjects:     s.corruptObjects,
		BytesDownloaded:    s.bytesDownloaded,
		BytesUploaded:      s.bytesUploaded,
		StoredBytes:        s.totalBytes,
		MaxBytes:           s.cfg.MaxTotalBytes,
		UtilizationPercent: calcUtilization(s.totalBytes, s.cfg.MaxTotalBytes),
		ObjectCount:        len(s.entries),
		UpdatedAt:          s.now().UTC(),
	}
	if s.corruptObjects > 0 {
		snap.Status = "degraded"
	}
	repoNames := make([]string, 0, len(s.repos))
	for name := range s.repos {
		repoNames = append(repoNames, name)
	}
	sort.Strings(repoNames)
	for _, name := range repoNames {
		rs := s.repos[name]
		snap.Repositories = append(snap.Repositories, RepoMetrics{
			Repository:      name,
			Hits:            rs.hits,
			Misses:          rs.misses,
			HitRatePercent:  calcHitRate(rs.hits, rs.misses),
			Puts:            rs.puts,
			Evictions:       rs.evictions,
			CorruptObjects:  rs.corruptObjects,
			BytesDownloaded: rs.bytesDownloaded,
			BytesUploaded:   rs.bytesUploaded,
			StoredBytes:     rs.storedBytes,
			ObjectCount:     rs.objectCount,
		})
	}
	return snap
}

// WriteMetricsFile atomically writes the current MetricsSnapshot JSON to path.
func (s *Store) WriteMetricsFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := json.MarshalIndent(s.Metrics(), "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cache-metrics-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func calcHitRate(hits, misses uint64) float64 {
	total := hits + misses
	if total == 0 {
		return 0
	}
	return float64(int((float64(hits)/float64(total))*10000+0.5)) / 100
}

func calcUtilization(used, max int64) float64 {
	if max <= 0 || used <= 0 {
		return 0
	}
	pct := (float64(used) / float64(max)) * 100
	if pct > 100 {
		pct = 100
	}
	return float64(int(pct*100+0.5)) / 100
}
