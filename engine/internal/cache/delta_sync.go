// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func prefetchDeltaManifest(ctx context.Context, client *Client, owner, repo string, manifest Manifest, opts ZigSyncOptions, res *SyncResult) {
	if err := os.MkdirAll(opts.CacheDir, 0o755); err != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("create cache dir: %v", err)
		return
	}
	cleanCacheDir, err := filepath.Abs(opts.CacheDir)
	if err != nil {
		res.FailOpen = true
		res.Warning = err.Error()
		return
	}

	var totalBytes int64
	var filesProcessed int64
	var pkgsFetched int64
	var objsFetched int64
	var objsSkipped int64

	// Layer 1: restore missing immutable Zig packages under p/<pkgHash>.
	for _, pkgHash := range manifest.Packages {
		pkgDir, ok := safeArchiveTarget(cleanCacheDir, "p/"+pkgHash)
		if !ok {
			res.FailOpen = true
			res.Corrupt = true
			res.Warning = fmt.Sprintf("unsafe package hash %q in manifest", pkgHash)
			return
		}
		if info, statErr := os.Stat(pkgDir); statErr == nil && info.IsDir() {
			if entries, rdErr := os.ReadDir(pkgDir); rdErr == nil && len(entries) > 0 {
				atomic.AddInt64(&objsSkipped, 1)
				continue
			}
		}
		tmpPkg, err := os.CreateTemp("", "ra8-zig-pkg-*.tar.zst")
		if err != nil {
			res.FailOpen = true
			res.Warning = fmt.Sprintf("create temp package file: %v", err)
			return
		}
		tmpPath := tmpPkg.Name()
		_ = tmpPkg.Close()
		expectedSHA := manifest.PackageDigests[pkgHash]
		n, gotSHA, err := client.GetSharedPkgToFile(ctx, pkgHash, expectedSHA, tmpPath)
		if err != nil {
			_ = os.Remove(tmpPath)
			res.FailOpen = true
			if errors.Is(err, errCorruptObject) || errors.Is(err, errDigestMismatch) {
				res.Corrupt = true
			}
			res.Warning = fmt.Sprintf("layer-1 zig-pkg fetch fail-open (%s): %v", pkgHash, err)
			return
		}
		verifySHA := expectedSHA
		if verifySHA == "" {
			verifySHA = gotSHA
		}
		unpacked, err := unpackArchiveVerified(tmpPath, verifySHA, pkgDir)
		_ = os.Remove(tmpPath)
		if err != nil {
			res.FailOpen = true
			res.Corrupt = true
			res.Warning = fmt.Sprintf("layer-1 zig-pkg unpack fail-open (%s): %v", pkgHash, err)
			return
		}
		atomic.AddInt64(&totalBytes, n)
		atomic.AddInt64(&filesProcessed, int64(unpacked))
		atomic.AddInt64(&pkgsFetched, 1)
	}

	// Layer 3: concurrently fetch missing zstd CAS objects into o/, h/, etc.
	workCh := make(chan DeltaObjectEntry, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		workCh <- entry
	}
	close(workCh)

	workers := effectiveConcurrency(opts.Concurrency)
	if workers > len(manifest.Entries) && len(manifest.Entries) > 0 {
		workers = len(manifest.Entries)
	}
	var firstErr error
	var errOnce sync.Once
	var corruptFlag int32
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range workCh {
				if ctx.Err() != nil {
					errOnce.Do(func() { firstErr = ctx.Err() })
					return
				}
				dstPath, ok := safeArchiveTarget(cleanCacheDir, entry.Path)
				if !ok {
					atomic.StoreInt32(&corruptFlag, 1)
					errOnce.Do(func() { firstErr = fmt.Errorf("%w: unsafe delta path %q", errCorruptObject, entry.Path) })
					return
				}
				if localFileMatches(dstPath, entry.SizeBytes, entry.RawSHA256) {
					atomic.AddInt64(&objsSkipped, 1)
					continue
				}
				tmpBlob, err := os.CreateTemp("", "ra8-delta-dl-*.zst")
				if err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				tmpPath := tmpBlob.Name()
				_ = tmpBlob.Close()
				n, err := client.GetBlobToFile(ctx, owner, repo, entry.BlobSHA256, tmpPath)
				if err != nil {
					_ = os.Remove(tmpPath)
					if errors.Is(err, errCorruptObject) || errors.Is(err, errDigestMismatch) {
						atomic.StoreInt32(&corruptFlag, 1)
					}
					errOnce.Do(func() { firstErr = fmt.Errorf("fetch delta blob %s: %w", entry.BlobSHA256, err) })
					return
				}
				if _, err := decompressFileZstdVerified(tmpPath, dstPath, entry.RawSHA256, os.FileMode(entry.Mode)); err != nil {
					_ = os.Remove(tmpPath)
					atomic.StoreInt32(&corruptFlag, 1)
					errOnce.Do(func() { firstErr = fmt.Errorf("decompress delta %s: %w", entry.Path, err) })
					return
				}
				_ = os.Remove(tmpPath)
				atomic.AddInt64(&totalBytes, n)
				atomic.AddInt64(&filesProcessed, 1)
				atomic.AddInt64(&objsFetched, 1)
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		res.FailOpen = true
		if atomic.LoadInt32(&corruptFlag) != 0 {
			res.Corrupt = true
		}
		res.Warning = fmt.Sprintf("layer-3 delta prefetch fail-open (%s): %v", res.Key, firstErr)
		return
	}

	res.Hit = true
	res.BlobSHA256 = manifest.BlobSHA256
	res.BytesTransferred = totalBytes
	res.FilesProcessed = int(filesProcessed)
	res.PackagesFetched = int(pkgsFetched)
	res.DeltaObjectsFetched = int(objsFetched)
	res.DeltaObjectsSkipped = int(objsSkipped)
}

func localFileMatches(path string, wantSize int64, wantRawSHA string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != wantSize {
		return false
	}
	if wantRawSHA == "" {
		return true
	}
	got, err := fileSHA256Hex(path)
	return err == nil && strings.EqualFold(got, wantRawSHA)
}

type stagedDeltaObject struct {
	entry    DeltaObjectEntry
	tmpPath  string
	inMemory []byte
}

func (s *stagedDeltaObject) cleanup() {
	if s.tmpPath != "" {
		_ = os.Remove(s.tmpPath)
	}
}

// SyncZigCache performs 3-layer delta synchronization of opts.CacheDir:
//   - Layer 0: skips files unchanged from opts.SeedDir (0 B uploaded)
//   - Layer 1: uploads missing immutable p/<pkg_hash> archives as .tar.zst
//   - Layer 3: compresses o/, h/, b/, z/ objects with zstd level 3, queries
//     POST /blobs/missing in batch, uploads only missing delta blobs, and commits
//     a SchemaVersion 2 manifest scoped by job family.
//
// It is strictly fail-open so cache server outages never fail CI jobs.
func SyncZigCache(ctx context.Context, client *Client, opts ZigSyncOptions) SyncResult {
	start := time.Now()
	res := SyncResult{
		Operation:  "sync",
		Repository: opts.Repository,
		JobFamily:  resolveEffectiveScope(opts),
	}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	if client == nil || strings.TrimSpace(opts.Repository) == "" || strings.TrimSpace(opts.CacheDir) == "" {
		res.Skipped = true
		res.Warning = "cache sync skipped: client, repository, or cache dir not configured"
		return res
	}
	owner, repo, err := ParseRepoSlug(opts.Repository)
	if err != nil {
		res.FailOpen = true
		res.Warning = err.Error()
		return res
	}
	primaryKey, fallbackKey, err := resolveZigManifestKeys(opts)
	if err != nil {
		res.FailOpen = true
		res.Warning = err.Error()
		return res
	}
	res.Key = primaryKey

	if _, statErr := os.Stat(opts.CacheDir); errors.Is(statErr, os.ErrNotExist) {
		res.Skipped = true
		res.Warning = "cache directory does not exist; nothing to sync"
		return res
	}

	// Layer 1: discover and upload missing p/<pkg_hash> immutable package archives.
	packages, pkgDigests, pkgFiles, pkgsUploaded, pkgBytes, pkgErr := syncLayer1Packages(ctx, client, opts.CacheDir)
	if pkgErr != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("layer-1 zig-pkg sync fail-open: %v", pkgErr)
		return res
	}

	// Layer 3: walk remaining files (skipping p/, tmp/, *.lock, and unchanged Layer-0 seed files).
	staged, skippedSeed, stageErr := stageLayer3DeltaObjects(opts.CacheDir, opts.SeedDir)
	defer func() {
		for _, item := range staged {
			item.cleanup()
		}
	}()
	if stageErr != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("layer-3 delta stage fail-open: %v", stageErr)
		return res
	}

	totalFiles := pkgFiles + len(staged)
	if totalFiles == 0 {
		res.Skipped = true
		res.DeltaObjectsSkipped = skippedSeed
		res.Warning = "Zig cache directory has no new files to sync"
		return res
	}
	res.FilesProcessed = totalFiles
	res.PackagesUploaded = pkgsUploaded
	res.DeltaObjectsSkipped = skippedSeed

	entries := make([]DeltaObjectEntry, 0, len(staged))
	objectsMap := make(map[string]int64, len(staged))
	byBlob := make(map[string]*stagedDeltaObject, len(staged))
	digests := make([]string, 0, len(staged))
	for _, item := range staged {
		entries = append(entries, item.entry)
		if _, seen := byBlob[item.entry.BlobSHA256]; !seen {
			byBlob[item.entry.BlobSHA256] = item
			objectsMap[item.entry.BlobSHA256] = item.entry.SizeBytes
			digests = append(digests, item.entry.BlobSHA256)
		}
	}
	sort.Strings(digests)
	fingerprint := computeDeltaManifestFingerprint(packages, pkgDigests, entries)
	res.BlobSHA256 = fingerprint

	// Batch missing-blob query (Layer 3 delta check).
	missingResp, err := client.MissingBlobs(ctx, owner, repo, digests)
	if err != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("layer-3 missing-blobs query fail-open: %v", err)
		return res
	}

	var uploadedBlobs int64
	var deltaBytes int64
	if len(missingResp.Missing) > 0 {
		if upCount, upBytes, upErr := uploadMissingDeltaBlobs(ctx, client, owner, repo, missingResp.Missing, byBlob, opts.Concurrency); upErr != nil {
			res.FailOpen = true
			res.Warning = fmt.Sprintf("layer-3 delta upload fail-open: %v", upErr)
			return res
		} else {
			uploadedBlobs = upCount
			deltaBytes = upBytes
		}
	}

	if pkgsUploaded == 0 && uploadedBlobs == 0 {
		if existing, mErr := client.GetManifest(ctx, owner, repo, primaryKey); mErr == nil && existing.BlobSHA256 == fingerprint {
			res.Unchanged = true
			res.DeltaObjectsSkipped += len(missingResp.Present)
			return res
		}
	}

	zigVer := strings.TrimSpace(opts.ZigVersion)
	if zigVer == "" {
		zigVer = detectZigVersion()
	}
	osName := opts.OS
	if osName == "" {
		osName = runtime.GOOS
	}
	arch := opts.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	var totalCompSize int64
	for _, e := range entries {
		totalCompSize += e.CompressedBytes
	}
	m := Manifest{
		SchemaVersion:  ManifestSchemaDelta,
		Format:         DeltaFormatZstdV1,
		JobFamily:      resolveEffectiveScope(opts),
		BlobSHA256:     fingerprint,
		SizeBytes:      totalCompSize,
		OS:             osName,
		Arch:           arch,
		ZigVersion:     zigVer,
		Packages:       packages,
		PackageDigests: pkgDigests,
		Objects:        objectsMap,
		Entries:        entries,
	}
	if _, err := client.PutManifest(ctx, owner, repo, primaryKey, m); err != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("cache manifest upload fail-open (%s): %v", primaryKey, err)
		return res
	}
	if fallbackKey != "" && fallbackKey != primaryKey {
		_, _ = client.PutManifest(ctx, owner, repo, fallbackKey, m)
	}
	res.Uploaded = true
	res.BytesTransferred = pkgBytes + deltaBytes
	res.DeltaObjectsUploaded = int(uploadedBlobs)
	res.DeltaObjectsSkipped += len(missingResp.Present)
	return res
}

func syncLayer1Packages(ctx context.Context, client *Client, cacheDir string) (packages []string, pkgDigests map[string]string, fileCount int, uploaded int, bytesSent int64, err error) {
	pkgDigests = make(map[string]string)
	pDir := filepath.Join(cacheDir, "p")
	entries, readErr := os.ReadDir(pDir)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, pkgDigests, 0, 0, 0, nil
		}
		return nil, nil, 0, 0, 0, readErr
	}
	for _, de := range entries {
		if !de.IsDir() || strings.HasPrefix(de.Name(), ".") || de.Name() == "tmp" {
			continue
		}
		pkgHash, vErr := validateSharedPkgParam(de.Name())
		if vErr != nil {
			continue
		}
		pkgPath := filepath.Join(pDir, de.Name())
		filesInPkg := countRegularFiles(pkgPath)
		if filesInPkg == 0 {
			continue
		}
		packages = append(packages, pkgHash)
		fileCount += filesInPkg

		exists, existingSHA, headErr := client.HeadSharedPkg(ctx, pkgHash)
		if headErr != nil {
			return nil, nil, 0, 0, 0, headErr
		}
		if exists {
			if existingSHA != "" {
				pkgDigests[pkgHash] = existingSHA
			}
			continue
		}
		tmpPkg, tmpErr := os.CreateTemp("", "ra8-zig-pkg-up-*.tar.zst")
		if tmpErr != nil {
			return nil, nil, 0, 0, 0, tmpErr
		}
		tmpPath := tmpPkg.Name()
		_ = tmpPkg.Close()
		shaHex, sizeBytes, _, packErr := packDirectoryZstd(pkgPath, tmpPath)
		if packErr != nil {
			_ = os.Remove(tmpPath)
			return nil, nil, 0, 0, 0, packErr
		}
		putRes, putErr := client.PutSharedPkgFile(ctx, pkgHash, shaHex, tmpPath)
		_ = os.Remove(tmpPath)
		if putErr != nil {
			return nil, nil, 0, 0, 0, putErr
		}
		pkgDigests[pkgHash] = putRes.SHA256
		if !putRes.AlreadyExists {
			uploaded++
			bytesSent += sizeBytes
		}
	}
	sort.Strings(packages)
	return packages, pkgDigests, fileCount, uploaded, bytesSent, nil
}

func countRegularFiles(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "tmp" || d.Name() == ".tmp" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink == 0 && d.Type().IsRegular() &&
			!strings.HasSuffix(d.Name(), ".lock") && !strings.HasPrefix(d.Name(), ".tmp") {
			n++
		}
		return nil
	})
	return n
}

func stageLayer3DeltaObjects(cacheDir, seedDir string) ([]*stagedDeltaObject, int, error) {
	var staged []*stagedDeltaObject
	skippedSeed := 0

	err := filepath.WalkDir(cacheDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(cacheDir, path)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		name := d.Name()
		if d.IsDir() {
			if relSlash == "p" || name == "tmp" || name == ".tmp" {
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
		st, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		if isUnchangedFromSeed(seedDir, relSlash, path, st) {
			skippedSeed++
			return nil
		}
		item, stageErr := stageSingleDeltaFile(path, relSlash, st)
		if stageErr != nil {
			return stageErr
		}
		staged = append(staged, item)
		return nil
	})
	if err != nil {
		for _, item := range staged {
			item.cleanup()
		}
		return nil, skippedSeed, err
	}
	sort.Slice(staged, func(i, j int) bool { return staged[i].entry.Path < staged[j].entry.Path })
	return staged, skippedSeed, nil
}

func stageSingleDeltaFile(absPath, relSlash string, info os.FileInfo) (*stagedDeltaObject, error) {
	mode := uint32(info.Mode().Perm())
	if mode == 0 {
		mode = 0o644
	}
	if info.Size() <= maxInMemoryDeltaObject {
		raw, err := os.ReadFile(absPath)
		if err != nil {
			return nil, err
		}
		comp, err := compressBytesZstd(raw)
		if err != nil {
			return nil, err
		}
		return &stagedDeltaObject{
			entry: DeltaObjectEntry{
				Path:            relSlash,
				BlobSHA256:      sha256HexBytes(comp),
				RawSHA256:       sha256HexBytes(raw),
				SizeBytes:       int64(len(raw)),
				CompressedBytes: int64(len(comp)),
				Mode:            mode,
			},
			inMemory: comp,
		}, nil
	}
	tmp, err := os.CreateTemp("", "ra8-delta-stage-*.zst")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	blobSHA, compSize, rawSHA, rawSize, err := compressFileZstd(absPath, tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return &stagedDeltaObject{
		entry: DeltaObjectEntry{
			Path:            relSlash,
			BlobSHA256:      blobSHA,
			RawSHA256:       rawSHA,
			SizeBytes:       rawSize,
			CompressedBytes: compSize,
			Mode:            mode,
		},
		tmpPath: tmpPath,
	}, nil
}

func uploadMissingDeltaBlobs(ctx context.Context, client *Client, owner, repo string, missing []string, byBlob map[string]*stagedDeltaObject, concurrency int) (int64, int64, error) {
	workCh := make(chan string, len(missing))
	for _, digest := range missing {
		workCh <- digest
	}
	close(workCh)

	workers := effectiveConcurrency(concurrency)
	if workers > len(missing) {
		workers = len(missing)
	}
	var uploadedCount int64
	var uploadedBytes int64
	var firstErr error
	var errOnce sync.Once
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for digest := range workCh {
				if ctx.Err() != nil {
					errOnce.Do(func() { firstErr = ctx.Err() })
					return
				}
				item := byBlob[digest]
				if item == nil {
					continue
				}
				var putRes PutResult
				var err error
				if item.tmpPath != "" {
					putRes, err = client.PutBlobFile(ctx, owner, repo, digest, item.tmpPath)
				} else {
					putRes, err = client.PutBlobBytes(ctx, owner, repo, digest, item.inMemory)
				}
				if err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				if !putRes.AlreadyExists {
					atomic.AddInt64(&uploadedCount, 1)
					atomic.AddInt64(&uploadedBytes, putRes.SizeBytes)
				}
			}
		}()
	}
	wg.Wait()
	return uploadedCount, uploadedBytes, firstErr
}
