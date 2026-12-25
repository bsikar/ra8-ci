// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxExtractedArchiveBytes int64 = 8 << 30
	defaultDeltaConcurrency        = 8
	maxInMemoryDeltaObject   int64 = 16 << 20
)

// ZigSyncOptions configures fail-open 3-layer Zig cache prefetch and sync operations.
type ZigSyncOptions struct {
	Repository  string
	Workspace   string
	CacheDir    string
	SeedDir     string
	Key         string
	FallbackKey string
	Scope       string
	JobFamily   string
	OS          string
	Arch        string
	ZigVersion  string
	Concurrency int
}

// SyncResult describes the outcome of a fail-open 3-layer cache prefetch or sync.
type SyncResult struct {
	Operation            string `json:"operation"`
	Repository           string `json:"repository,omitempty"`
	JobFamily            string `json:"job_family,omitempty"`
	Key                  string `json:"key,omitempty"`
	FallbackUsed         bool   `json:"fallback_used,omitempty"`
	Hit                  bool   `json:"hit,omitempty"`
	Uploaded             bool   `json:"uploaded,omitempty"`
	Unchanged            bool   `json:"unchanged,omitempty"`
	Skipped              bool   `json:"skipped,omitempty"`
	FailOpen             bool   `json:"fail_open,omitempty"`
	Corrupt              bool   `json:"corrupt,omitempty"`
	BlobSHA256           string `json:"blob_sha256,omitempty"`
	BytesTransferred     int64  `json:"bytes_transferred,omitempty"`
	FilesProcessed       int    `json:"files_processed,omitempty"`
	SeededFiles          int    `json:"seeded_files,omitempty"`
	PackagesFetched      int    `json:"packages_fetched,omitempty"`
	PackagesUploaded     int    `json:"packages_uploaded,omitempty"`
	DeltaObjectsFetched  int    `json:"delta_objects_fetched,omitempty"`
	DeltaObjectsUploaded int    `json:"delta_objects_uploaded,omitempty"`
	DeltaObjectsSkipped  int    `json:"delta_objects_skipped,omitempty"`
	DurationMS           int64  `json:"duration_ms"`
	Warning              string `json:"warning,omitempty"`
}

func resolveEffectiveScope(opts ZigSyncOptions) string {
	if jf := sanitizeKeyToken(opts.JobFamily); jf != "" {
		return jf
	}
	if sc := sanitizeKeyToken(opts.Scope); sc != "" {
		return sc
	}
	return "global"
}

// resolveZigManifestKeys derives a deterministic primary cache key (from job
// family / scope, OS, arch, Zig version, and build.zig / build.zig.zon inputs)
// and a branch-agnostic fallback key.
func resolveZigManifestKeys(opts ZigSyncOptions) (string, string, error) {
	osName := strings.TrimSpace(opts.OS)
	if osName == "" {
		osName = runtime.GOOS
	}
	arch := strings.TrimSpace(opts.Arch)
	if arch == "" {
		arch = runtime.GOARCH
	}
	zigVer := strings.TrimSpace(opts.ZigVersion)
	if zigVer == "" {
		zigVer = detectZigVersion()
	}
	scope := resolveEffectiveScope(opts)
	fallback := fmt.Sprintf("zig-%s-%s-%s-%s-latest", scope, sanitizeKeyToken(osName), sanitizeKeyToken(arch), sanitizeKeyToken(zigVer))
	if strings.TrimSpace(opts.FallbackKey) != "" {
		validFB, err := validateManifestKey(opts.FallbackKey)
		if err != nil {
			return "", "", err
		}
		fallback = validFB
	}
	if strings.TrimSpace(opts.Key) != "" {
		validKey, err := validateManifestKey(opts.Key)
		if err != nil {
			return "", "", err
		}
		return validKey, fallback, nil
	}
	inputHash := hashWorkspaceZigInputs(opts.Workspace, osName, arch, zigVer, scope)
	primary := fmt.Sprintf("zig-%s-%s-%s-%s-%s", scope, sanitizeKeyToken(osName), sanitizeKeyToken(arch), sanitizeKeyToken(zigVer), inputHash[:16])
	return primary, fallback, nil
}

func sanitizeKeyToken(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), ".-_")
}

func detectZigVersion() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "zig", "version").Output()
	if err != nil {
		return "unknown"
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		return "unknown"
	}
	return v
}

func hashWorkspaceZigInputs(workspace, osName, arch, zigVer, scope string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "os=%s\narch=%s\nzig=%s\nscope=%s\n", osName, arch, zigVer, scope)
	if strings.TrimSpace(workspace) == "" {
		return hex.EncodeToString(h.Sum(nil))
	}
	var relFiles []string
	_ = filepath.WalkDir(workspace, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == ".zig-cache" || name == "zig-out" || name == "zig-pkg" || name == "node_modules" {
				return filepath.SkipDir
			}
			rel, relErr := filepath.Rel(workspace, path)
			if relErr == nil && rel != "." && strings.Count(filepath.ToSlash(rel), "/") >= 4 {
				return filepath.SkipDir
			}
			return nil
		}
		if name == "build.zig" || name == "build.zig.zon" {
			if rel, relErr := filepath.Rel(workspace, path); relErr == nil {
				relFiles = append(relFiles, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	sort.Strings(relFiles)
	for _, rel := range relFiles {
		data, err := os.ReadFile(filepath.Join(workspace, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(h, "file:%s:%d\n", rel, len(data))
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// packDirectory creates a deterministic zstd-compressed tar archive of srcDir.
func packDirectory(srcDir, outPath string) (string, int64, int, error) {
	return packDirectoryZstd(srcDir, outPath)
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// unpackArchiveVerified verifies archivePath SHA-256 equals expectedSHA (when
// non-empty), auto-detects zstd or gzip framing, and safely extracts regular
// files into destDir without path traversal or symlink escapes.
func unpackArchiveVerified(archivePath, expectedSHA, destDir string) (int, error) {
	var digest string
	if strings.TrimSpace(expectedSHA) != "" {
		var err error
		digest, err = validateDigest(expectedSHA)
		if err != nil {
			return 0, err
		}
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if digest != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return 0, err
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != digest {
			return 0, fmt.Errorf("%w: archive sha256 %s != expected %s", errCorruptObject, got, digest)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, err
		}
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return 0, err
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return 0, err
	}
	decomp, closeDecomp, err := openArchiveDecompressor(f)
	if err != nil {
		return 0, err
	}
	defer func() { _ = closeDecomp() }()

	tr := tar.NewReader(decomp)
	var totalExtracted int64
	filesCount := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return filesCount, fmt.Errorf("%w: invalid tar stream: %v", errCorruptObject, err)
		}
		targetPath, ok := safeArchiveTarget(cleanDest, hdr.Name)
		if !ok {
			return filesCount, fmt.Errorf("%w: unsafe archive entry %q", errCorruptObject, hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return filesCount, err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || totalExtracted+hdr.Size > maxExtractedArchiveBytes {
				return filesCount, errTooLarge
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return filesCount, err
			}
			if err := writeExtractedFile(targetPath, tr, hdr.Size, os.FileMode(hdr.Mode)&0o755); err != nil {
				return filesCount, err
			}
			totalExtracted += hdr.Size
			filesCount++
		default:
			return filesCount, fmt.Errorf("%w: unsupported archive entry type %q for %s", errCorruptObject, hdr.Typeflag, hdr.Name)
		}
	}
	return filesCount, nil
}

func safeArchiveTarget(cleanDest, entryName string) (string, bool) {
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(entryName, "./")))
	if cleaned == "." || cleaned == "" || filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") || strings.Contains(entryName, "\x00") {
		return "", false
	}
	full := filepath.Join(cleanDest, cleaned)
	rel, err := filepath.Rel(cleanDest, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return full, true
}

func writeExtractedFile(dst string, r io.Reader, size int64, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".ra8-unpack-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	n, err := io.CopyN(tmp, r, size)
	if err != nil || n != size {
		cleanup()
		return fmt.Errorf("%w: truncated tar entry %s", errCorruptObject, dst)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dst)
}

func effectiveConcurrency(n int) int {
	if n <= 0 {
		return defaultDeltaConcurrency
	}
	if n > 32 {
		return 32
	}
	return n
}

func computeDeltaManifestFingerprint(packages []string, pkgDigests map[string]string, entries []DeltaObjectEntry) string {
	h := sha256.New()
	sortedPkgs := append([]string(nil), packages...)
	sort.Strings(sortedPkgs)
	for _, p := range sortedPkgs {
		_, _ = fmt.Fprintf(h, "pkg:%s:%s\n", p, pkgDigests[p])
	}
	sortedEntries := append([]DeltaObjectEntry(nil), entries...)
	sort.Slice(sortedEntries, func(i, j int) bool { return sortedEntries[i].Path < sortedEntries[j].Path })
	for _, e := range sortedEntries {
		_, _ = fmt.Fprintf(h, "obj:%s:%s:%s:%d:%o\n", e.Path, e.BlobSHA256, e.RawSHA256, e.SizeBytes, e.Mode)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PrefetchZigCache populates opts.CacheDir across all 3 tiers:
// Layer 0 baked VM seed hardlink, Layer 1 shared immutable zig-pkg archives,
// and Layer 3 fine-grained zstd CAS deltas (with v1 tarball fallback).
// It is strictly fail-open so offline/corrupt caches never fail CI jobs.
func PrefetchZigCache(ctx context.Context, client *Client, opts ZigSyncOptions) SyncResult {
	start := time.Now()
	res := SyncResult{
		Operation:  "prefetch",
		Repository: opts.Repository,
		JobFamily:  resolveEffectiveScope(opts),
	}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	if strings.TrimSpace(opts.CacheDir) != "" && strings.TrimSpace(opts.SeedDir) != "" {
		if seedRes, err := SeedZigCache(opts.SeedDir, opts.CacheDir); err == nil {
			res.SeededFiles = seedRes.Hardlinked + seedRes.Copied
		}
	}

	if client == nil || strings.TrimSpace(opts.Repository) == "" || strings.TrimSpace(opts.CacheDir) == "" {
		res.Skipped = true
		res.Warning = "cache prefetch skipped: client, repository, or cache dir not configured"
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

	manifest, err := client.GetManifest(ctx, owner, repo, primaryKey)
	if err != nil && errors.Is(err, errNotFound) && fallbackKey != "" && fallbackKey != primaryKey {
		manifest, err = client.GetManifest(ctx, owner, repo, fallbackKey)
		if err == nil {
			res.FallbackUsed = true
			res.Key = fallbackKey
		}
	}
	if err != nil {
		res.FailOpen = true
		if errors.Is(err, errCorruptObject) {
			res.Corrupt = true
		}
		res.Warning = fmt.Sprintf("cache prefetch miss/fail-open (%s): %v", res.Key, err)
		return res
	}

	if manifest.SchemaVersion == ManifestSchemaDelta {
		prefetchDeltaManifest(ctx, client, owner, repo, manifest, opts, &res)
		return res
	}
	prefetchLegacyTarball(ctx, client, owner, repo, manifest, opts, &res)
	return res
}

func prefetchLegacyTarball(ctx context.Context, client *Client, owner, repo string, manifest Manifest, opts ZigSyncOptions, res *SyncResult) {
	tmpArchive, err := os.CreateTemp("", "ra8-zig-prefetch-*.tar.zst")
	if err != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("create prefetch temp file: %v", err)
		return
	}
	tmpPath := tmpArchive.Name()
	_ = tmpArchive.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	n, err := client.GetBlobToFile(ctx, owner, repo, manifest.BlobSHA256, tmpPath)
	if err != nil {
		res.FailOpen = true
		if errors.Is(err, errCorruptObject) || errors.Is(err, errDigestMismatch) {
			res.Corrupt = true
		}
		res.Warning = fmt.Sprintf("cache blob fetch fail-open (%s): %v", manifest.BlobSHA256, err)
		return
	}
	files, err := unpackArchiveVerified(tmpPath, manifest.BlobSHA256, opts.CacheDir)
	if err != nil {
		res.FailOpen = true
		res.Corrupt = true
		res.Warning = fmt.Sprintf("cache unpack fail-open (%s): %v", manifest.BlobSHA256, err)
		return
	}
	res.Hit = true
	res.BlobSHA256 = manifest.BlobSHA256
	res.BytesTransferred = n
	res.FilesProcessed = files
}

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
