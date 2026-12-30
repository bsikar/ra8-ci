// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func validateSharedPkgParam(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimSuffix(trimmed, ".tar.zst")
	if !manifestKeyPattern.MatchString(trimmed) || strings.Contains(trimmed, "..") || strings.HasPrefix(trimmed, ".") {
		return "", fmt.Errorf("%w: invalid zig package hash %q", errInvalid, raw)
	}
	return trimmed, nil
}

func validateArtifactName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if !segmentPattern.MatchString(trimmed) || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%w: invalid artifact name %q", errInvalid, name)
	}
	return trimmed, nil
}

func validateArtifactKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if !manifestKeyPattern.MatchString(trimmed) || strings.Contains(trimmed, "..") || strings.HasPrefix(trimmed, ".") {
		return "", fmt.Errorf("%w: invalid artifact content key %q", errInvalid, key)
	}
	return trimmed, nil
}

func sharedPkgBackendKey(pkgHash string) string {
	return fmt.Sprintf("shared/zig-pkg/%s.tar.zst", pkgHash)
}

func sharedPkgMetaKey(pkgHash string) string {
	return fmt.Sprintf("shared/zig-pkg/%s.meta.json", pkgHash)
}

func artifactBackendKey(owner, repo, name, contentKey string) string {
	return fmt.Sprintf("repos/%s/%s/artifacts/%s/%s", owner, repo, name, contentKey)
}

func artifactMetaKey(owner, repo, name, contentKey string) string {
	return fmt.Sprintf("repos/%s/%s/artifacts/%s/%s.meta.json", owner, repo, name, contentKey)
}

func parseIndexedObjectKey(key string) (repoSlug, id, metaKey string, ok bool) {
	if slug, shaHex, isBlob := parseBlobBackendKey(key); isBlob {
		return slug, slug + "/" + shaHex, "", true
	}
	parts := strings.Split(strings.TrimPrefix(key, "/"), "/")
	if len(parts) == 3 && parts[0] == "shared" && parts[1] == "zig-pkg" && strings.HasSuffix(parts[2], ".tar.zst") {
		pkgHash, err := validateSharedPkgParam(parts[2])
		if err != nil {
			return "", "", "", false
		}
		return sharedPkgRepoKey, sharedPkgRepoKey + "/" + pkgHash, sharedPkgMetaKey(pkgHash), true
	}
	if len(parts) == 6 && parts[0] == "repos" && parts[3] == "artifacts" && !strings.HasSuffix(parts[5], ".meta.json") {
		slug, err := validateRepo(parts[1], parts[2])
		if err != nil {
			return "", "", "", false
		}
		name, err := validateArtifactName(parts[4])
		if err != nil {
			return "", "", "", false
		}
		artKey, err := validateArtifactKey(parts[5])
		if err != nil {
			return "", "", "", false
		}
		return slug, fmt.Sprintf("%s/artifact/%s/%s", slug, name, artKey), artifactMetaKey(parts[1], parts[2], name, artKey), true
	}
	return "", "", "", false
}

func (s *Store) readObjectMeta(ctx context.Context, metaKey string) (objectMeta, bool) {
	rc, _, err := s.backend.Get(ctx, metaKey)
	if err != nil {
		return objectMeta{}, false
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, 64<<10))
	if err != nil {
		return objectMeta{}, false
	}
	var m objectMeta
	if err := json.Unmarshal(raw, &m); err != nil || !sha256HexPattern.MatchString(m.SHA256) {
		return objectMeta{}, false
	}
	return m, true
}

func (s *Store) writeObjectMeta(ctx context.Context, metaKey, shaHex string, size int64, now time.Time) error {
	raw, err := json.Marshal(objectMeta{
		SHA256:    shaHex,
		SizeBytes: size,
		UpdatedAt: now,
	})
	if err != nil {
		return err
	}
	return s.backend.Put(ctx, metaKey, bytes.NewReader(raw), int64(len(raw)), sha256HexBytes(raw))
}

func (s *Store) stageVerifiedUpload(r io.Reader, expectedSHA string) (tmp *os.File, tmpPath, gotSHA string, size int64, err error) {
	var wantSHA string
	if strings.TrimSpace(expectedSHA) != "" {
		wantSHA, err = validateDigest(expectedSHA)
		if err != nil {
			return nil, "", "", 0, err
		}
	}
	tmp, err = s.stageTempFile("ra8-cache-layer-put-*")
	if err != nil {
		return nil, "", "", 0, err
	}
	tmpPath = tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(r, s.cfg.MaxObjectBytes+1))
	if copyErr != nil {
		cleanup()
		return nil, "", "", 0, copyErr
	}
	if n > s.cfg.MaxObjectBytes {
		cleanup()
		return nil, "", "", 0, errTooLarge
	}
	gotSHA = hex.EncodeToString(hasher.Sum(nil))
	if wantSHA != "" && gotSHA != wantSHA {
		cleanup()
		return nil, "", "", 0, fmt.Errorf("%w: got %s want %s", errDigestMismatch, gotSHA, wantSHA)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, "", "", 0, err
	}
	return tmp, tmpPath, gotSHA, n, nil
}

// PutSharedPkg stores an immutable Layer-1 Zig package archive under
// shared/zig-pkg/<pkg_hash>.tar.zst. Re-uploading identical bytes is idempotent;
// attempting to overwrite an existing package with different bytes returns
// errImmutableConflict.
func (s *Store) PutSharedPkg(ctx context.Context, pkgParam, expectedSHA string, r io.Reader) (PutResult, error) {
	pkgHash, err := validateSharedPkgParam(pkgParam)
	if err != nil {
		return PutResult{}, err
	}
	tmp, tmpPath, gotSHA, n, err := s.stageVerifiedUpload(r, expectedSHA)
	if err != nil {
		return PutResult{}, err
	}
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	bKey := sharedPkgBackendKey(pkgHash)
	mKey := sharedPkgMetaKey(pkgHash)
	id := sharedPkgRepoKey + "/" + pkgHash
	now := s.now().UTC()

	unlock := s.lockKey(id)
	defer unlock()

	if _, found, headErr := s.backend.Head(ctx, bKey); headErr == nil && found {
		if meta, ok := s.readObjectMeta(ctx, mKey); ok {
			if meta.SHA256 != gotSHA {
				cleanupTmp()
				return PutResult{}, fmt.Errorf("%w: shared zig-pkg %s already committed with %s", errImmutableConflict, pkgHash, meta.SHA256)
			}
			_ = s.backend.Touch(ctx, bKey, now)
			cleanupTmp()
			s.touchIndexedEntry(id, now)
			return PutResult{SHA256: gotSHA, SizeBytes: n, AlreadyExists: true}, nil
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
		if err := s.backend.Put(ctx, bKey, tmp, n, gotSHA); err != nil {
			cleanupTmp()
			return PutResult{}, err
		}
		cleanupTmp()
	}
	if err := s.writeObjectMeta(ctx, mKey, gotSHA, n, now); err != nil {
		_ = s.backend.Delete(ctx, bKey)
		return PutResult{}, err
	}

	evictedCount, evictedBytes := s.recordPutAndEvict(ctx, sharedPkgRepoKey, id, bKey, mKey, gotSHA, n, now)
	return PutResult{
		SHA256:        gotSHA,
		SizeBytes:     n,
		AlreadyExists: false,
		EvictedCount:  evictedCount,
		EvictedBytes:  evictedBytes,
	}, nil
}

// GetSharedPkg retrieves and integrity-verifies a Layer-1 immutable Zig package archive.
func (s *Store) GetSharedPkg(ctx context.Context, pkgParam string) (io.ReadCloser, int64, string, error) {
	pkgHash, err := validateSharedPkgParam(pkgParam)
	if err != nil {
		return nil, 0, "", err
	}
	bKey := sharedPkgBackendKey(pkgHash)
	mKey := sharedPkgMetaKey(pkgHash)
	id := sharedPkgRepoKey + "/" + pkgHash
	return s.getVerifiedKeyedObject(ctx, sharedPkgRepoKey, id, bKey, mKey)
}

// HeadSharedPkg reports whether a Layer-1 Zig package archive exists.
func (s *Store) HeadSharedPkg(ctx context.Context, pkgParam string) (int64, string, bool, error) {
	pkgHash, err := validateSharedPkgParam(pkgParam)
	if err != nil {
		return 0, "", false, err
	}
	bKey := sharedPkgBackendKey(pkgHash)
	mKey := sharedPkgMetaKey(pkgHash)
	id := sharedPkgRepoKey + "/" + pkgHash
	info, found, err := s.backend.Head(ctx, bKey)
	if err != nil || !found {
		return 0, "", found, err
	}
	now := s.now().UTC()
	_ = s.backend.Touch(ctx, bKey, now)
	s.touchIndexedEntry(id, now)
	var shaHex string
	if meta, ok := s.readObjectMeta(ctx, mKey); ok {
		shaHex = meta.SHA256
	}
	return info.SizeBytes, shaHex, true, nil
}

// PutArtifact stores a Layer-2 compiled harness or tool artifact under
// repos/<owner>/<repo>/artifacts/<name>/<contentKey>.
func (s *Store) PutArtifact(ctx context.Context, owner, repo, name, contentKey, expectedSHA string, r io.Reader) (PutResult, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return PutResult{}, err
	}
	validName, err := validateArtifactName(name)
	if err != nil {
		return PutResult{}, err
	}
	validKey, err := validateArtifactKey(contentKey)
	if err != nil {
		return PutResult{}, err
	}
	tmp, tmpPath, gotSHA, n, err := s.stageVerifiedUpload(r, expectedSHA)
	if err != nil {
		return PutResult{}, err
	}
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	bKey := artifactBackendKey(owner, repo, validName, validKey)
	mKey := artifactMetaKey(owner, repo, validName, validKey)
	id := fmt.Sprintf("%s/artifact/%s/%s", repoSlug, validName, validKey)
	now := s.now().UTC()

	unlock := s.lockKey(id)
	defer unlock()

	if _, found, headErr := s.backend.Head(ctx, bKey); headErr == nil && found {
		if meta, ok := s.readObjectMeta(ctx, mKey); ok && meta.SHA256 == gotSHA {
			_ = s.backend.Touch(ctx, bKey, now)
			cleanupTmp()
			s.touchIndexedEntry(id, now)
			return PutResult{SHA256: gotSHA, SizeBytes: n, AlreadyExists: true}, nil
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
		if err := s.backend.Put(ctx, bKey, tmp, n, gotSHA); err != nil {
			cleanupTmp()
			return PutResult{}, err
		}
		cleanupTmp()
	}
	if err := s.writeObjectMeta(ctx, mKey, gotSHA, n, now); err != nil {
		_ = s.backend.Delete(ctx, bKey)
		return PutResult{}, err
	}

	evictedCount, evictedBytes := s.recordPutAndEvict(ctx, repoSlug, id, bKey, mKey, gotSHA, n, now)
	return PutResult{
		SHA256:        gotSHA,
		SizeBytes:     n,
		AlreadyExists: false,
		EvictedCount:  evictedCount,
		EvictedBytes:  evictedBytes,
	}, nil
}

// GetArtifact retrieves and integrity-verifies a Layer-2 harness/tool artifact.
func (s *Store) GetArtifact(ctx context.Context, owner, repo, name, contentKey string) (io.ReadCloser, int64, string, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return nil, 0, "", err
	}
	validName, err := validateArtifactName(name)
	if err != nil {
		return nil, 0, "", err
	}
	validKey, err := validateArtifactKey(contentKey)
	if err != nil {
		return nil, 0, "", err
	}
	bKey := artifactBackendKey(owner, repo, validName, validKey)
	mKey := artifactMetaKey(owner, repo, validName, validKey)
	id := fmt.Sprintf("%s/artifact/%s/%s", repoSlug, validName, validKey)
	return s.getVerifiedKeyedObject(ctx, repoSlug, id, bKey, mKey)
}

// HeadArtifact checks whether a Layer-2 harness/tool artifact exists.
func (s *Store) HeadArtifact(ctx context.Context, owner, repo, name, contentKey string) (int64, string, bool, error) {
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		return 0, "", false, err
	}
	validName, err := validateArtifactName(name)
	if err != nil {
		return 0, "", false, err
	}
	validKey, err := validateArtifactKey(contentKey)
	if err != nil {
		return 0, "", false, err
	}
	bKey := artifactBackendKey(owner, repo, validName, validKey)
	mKey := artifactMetaKey(owner, repo, validName, validKey)
	id := fmt.Sprintf("%s/artifact/%s/%s", repoSlug, validName, validKey)
	info, found, err := s.backend.Head(ctx, bKey)
	if err != nil || !found {
		return 0, "", found, err
	}
	now := s.now().UTC()
	_ = s.backend.Touch(ctx, bKey, now)
	s.touchIndexedEntry(id, now)
	var shaHex string
	if meta, ok := s.readObjectMeta(ctx, mKey); ok {
		shaHex = meta.SHA256
	}
	return info.SizeBytes, shaHex, true, nil
}

// MissingBlobs checks a batch of candidate SHA-256 digests against owner/repo
// and partitions them into missing and present lists for Layer-3 delta sync.
func (s *Store) MissingBlobs(ctx context.Context, owner, repo string, digests []string) (MissingBlobsResponse, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return MissingBlobsResponse{}, err
	}
	if len(digests) > MaxMissingBatchDigests {
		return MissingBlobsResponse{}, fmt.Errorf("%w: digest batch exceeds max %d", errInvalid, MaxMissingBatchDigests)
	}
	resp := MissingBlobsResponse{
		Missing: make([]string, 0, len(digests)),
		Present: make([]string, 0, len(digests)),
	}
	seen := make(map[string]struct{}, len(digests))
	for _, raw := range digests {
		d, err := validateDigest(raw)
		if err != nil {
			return MissingBlobsResponse{}, err
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		_, found, err := s.HeadBlob(ctx, owner, repo, d)
		if err != nil {
			return MissingBlobsResponse{}, err
		}
		if found {
			resp.Present = append(resp.Present, d)
		} else {
			resp.Missing = append(resp.Missing, d)
		}
	}
	return resp, nil
}

func (s *Store) getVerifiedKeyedObject(ctx context.Context, repoSlug, id, bKey, mKey string) (io.ReadCloser, int64, string, error) {
	unlock := s.lockKey(id)
	defer unlock()

	rc, _, err := s.backend.Get(ctx, bKey)
	if err != nil {
		if errors.Is(err, errNotFound) {
			s.recordMiss(repoSlug, id)
			return nil, 0, "", errNotFound
		}
		return nil, 0, "", err
	}
	meta, hasMeta := s.readObjectMeta(ctx, mKey)

	if f, ok := rc.(*os.File); ok {
		hasher := sha256.New()
		n, copyErr := io.Copy(hasher, io.LimitReader(f, s.cfg.MaxObjectBytes+1))
		if copyErr != nil {
			_ = f.Close()
			return nil, 0, "", copyErr
		}
		gotSHA := hex.EncodeToString(hasher.Sum(nil))
		if n > s.cfg.MaxObjectBytes || (hasMeta && gotSHA != meta.SHA256) {
			_ = f.Close()
			_ = s.backend.Delete(ctx, bKey)
			_ = s.backend.Delete(ctx, mKey)
			s.recordCorrupt(repoSlug, id)
			return nil, 0, "", errCorruptObject
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, 0, "", err
		}
		now := s.now().UTC()
		_ = s.backend.Touch(ctx, bKey, now)
		s.recordHitWithMeta(repoSlug, id, bKey, mKey, gotSHA, n, now)
		return f, n, gotSHA, nil
	}
	defer rc.Close()

	tmp, err := s.stageTempFile("ra8-cache-layer-get-*")
	if err != nil {
		return nil, 0, "", err
	}
	tmpPath := tmp.Name()
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(rc, s.cfg.MaxObjectBytes+1))
	if copyErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, 0, "", copyErr
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if n > s.cfg.MaxObjectBytes || (hasMeta && gotSHA != meta.SHA256) {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		_ = s.backend.Delete(ctx, bKey)
		_ = s.backend.Delete(ctx, mKey)
		s.recordCorrupt(repoSlug, id)
		return nil, 0, "", errCorruptObject
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, 0, "", err
	}
	now := s.now().UTC()
	_ = s.backend.Touch(ctx, bKey, now)
	s.recordHitWithMeta(repoSlug, id, bKey, mKey, gotSHA, n, now)
	return &tempFileReadCloser{file: tmp, path: tmpPath}, n, gotSHA, nil
}

func (s *Store) touchIndexedEntry(id string, now time.Time) {
	s.mu.Lock()
	if e := s.entries[id]; e != nil {
		e.lastAccessed = now
		s.lru.MoveToFront(e.elem)
	}
	s.mu.Unlock()
}

func (s *Store) recordPutAndEvict(ctx context.Context, repoSlug, id, bKey, mKey, shaHex string, size int64, now time.Time) (int, int64) {
	s.mu.Lock()
	if e, exists := s.entries[id]; exists {
		s.totalBytes -= e.sizeBytes
		rs := s.repoStatsLocked(repoSlug)
		rs.storedBytes -= e.sizeBytes
		e.sizeBytes = size
		e.sha256 = shaHex
		e.metaKey = mKey
		e.lastAccessed = now
		s.totalBytes += size
		rs.storedBytes += size
		s.lru.MoveToFront(e.elem)
	} else {
		e := &blobEntry{
			id:           id,
			repo:         repoSlug,
			sha256:       shaHex,
			backendKey:   bKey,
			metaKey:      mKey,
			sizeBytes:    size,
			lastAccessed: now,
		}
		e.elem = s.lru.PushFront(e)
		s.entries[id] = e
		s.totalBytes += size
		rs := s.repoStatsLocked(repoSlug)
		rs.storedBytes += size
		rs.objectCount++
	}
	s.puts++
	s.bytesUploaded += uint64(size)
	rs := s.repoStatsLocked(repoSlug)
	rs.puts++
	rs.bytesUploaded += uint64(size)
	evictList := s.planEvictionsLocked(repoSlug, id)
	s.mu.Unlock()

	return s.executeEvictions(ctx, evictList, false)
}

func (s *Store) recordHitWithMeta(repoSlug, id, bKey, mKey, shaHex string, size int64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hits++
	s.bytesDownloaded += uint64(size)
	rs := s.repoStatsLocked(repoSlug)
	rs.hits++
	rs.bytesDownloaded += uint64(size)
	if e := s.entries[id]; e != nil {
		e.lastAccessed = now
		s.lru.MoveToFront(e.elem)
	} else {
		e := &blobEntry{
			id:           id,
			repo:         repoSlug,
			sha256:       shaHex,
			backendKey:   bKey,
			metaKey:      mKey,
			sizeBytes:    size,
			lastAccessed: now,
		}
		e.elem = s.lru.PushFront(e)
		s.entries[id] = e
		s.totalBytes += size
		rs.storedBytes += size
		rs.objectCount++
	}
}

func validateDeltaManifestEntries(m *Manifest) ([]string, int64, error) {
	if len(m.Entries) == 0 && len(m.Objects) == 0 && len(m.Packages) == 0 {
		return nil, 0, fmt.Errorf("%w: delta manifest must contain objects, entries, or packages", errInvalid)
	}
	uniqueBlobs := make(map[string]struct{}, len(m.Objects)+len(m.Entries))
	var totalBytes int64
	for digest, sz := range m.Objects {
		norm, err := validateDigest(digest)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: delta manifest object key %q", errInvalid, digest)
		}
		if sz < 0 {
			return nil, 0, fmt.Errorf("%w: negative delta object size", errInvalid)
		}
		uniqueBlobs[norm] = struct{}{}
	}
	for i := range m.Entries {
		e := &m.Entries[i]
		if _, ok := safeArchiveTarget("/virtual-cache", e.Path); !ok {
			return nil, 0, fmt.Errorf("%w: unsafe delta entry path %q", errInvalid, e.Path)
		}
		normBlob, err := validateDigest(e.BlobSHA256)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: delta entry blob digest %q", errInvalid, e.BlobSHA256)
		}
		e.BlobSHA256 = normBlob
		if e.RawSHA256 != "" {
			normRaw, err := validateDigest(e.RawSHA256)
			if err != nil {
				return nil, 0, fmt.Errorf("%w: delta entry raw digest %q", errInvalid, e.RawSHA256)
			}
			e.RawSHA256 = normRaw
		}
		if e.SizeBytes < 0 || e.CompressedBytes < 0 {
			return nil, 0, fmt.Errorf("%w: negative delta entry size", errInvalid)
		}
		uniqueBlobs[normBlob] = struct{}{}
		totalBytes += e.CompressedBytes
	}
	for _, pkg := range m.Packages {
		if _, err := validateSharedPkgParam(pkg); err != nil {
			return nil, 0, err
		}
	}
	for pkg, digest := range m.PackageDigests {
		if _, err := validateSharedPkgParam(pkg); err != nil {
			return nil, 0, err
		}
		if _, err := validateDigest(digest); err != nil {
			return nil, 0, err
		}
	}
	digests := make([]string, 0, len(uniqueBlobs))
	for d := range uniqueBlobs {
		digests = append(digests, d)
	}
	return digests, totalBytes, nil
}
