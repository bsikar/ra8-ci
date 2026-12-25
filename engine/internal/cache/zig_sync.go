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
