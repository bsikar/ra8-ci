// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"archive/tar"
	"compress/gzip"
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

const maxExtractedArchiveBytes int64 = 8 << 30

// ZigSyncOptions configures fail-open Zig cache prefetch and sync operations.
type ZigSyncOptions struct {
	Repository  string
	Workspace   string
	CacheDir    string
	Key         string
	FallbackKey string
	Scope       string
	OS          string
	Arch        string
	ZigVersion  string
}

// SyncResult describes the outcome of a fail-open cache prefetch or sync.
type SyncResult struct {
	Operation        string `json:"operation"`
	Repository       string `json:"repository,omitempty"`
	Key              string `json:"key,omitempty"`
	FallbackUsed     bool   `json:"fallback_used,omitempty"`
	Hit              bool   `json:"hit,omitempty"`
	Uploaded         bool   `json:"uploaded,omitempty"`
	Unchanged        bool   `json:"unchanged,omitempty"`
	Skipped          bool   `json:"skipped,omitempty"`
	FailOpen         bool   `json:"fail_open,omitempty"`
	Corrupt          bool   `json:"corrupt,omitempty"`
	BlobSHA256       string `json:"blob_sha256,omitempty"`
	BytesTransferred int64  `json:"bytes_transferred,omitempty"`
	FilesProcessed   int    `json:"files_processed,omitempty"`
	DurationMS       int64  `json:"duration_ms"`
	Warning          string `json:"warning,omitempty"`
}

// ResolveZigManifestKeys derives a deterministic primary cache key (from OS,
// arch, Zig version, and build.zig / build.zig.zon inputs) and a branch-agnostic
// fallback key.
func ResolveZigManifestKeys(opts ZigSyncOptions) (string, string, error) {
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
	scope := sanitizeKeyToken(opts.Scope)
	if scope == "" {
		scope = "global"
	}
	fallback := fmt.Sprintf("zig-%s-%s-%s-%s-latest", scope, sanitizeKeyToken(osName), sanitizeKeyToken(arch), sanitizeKeyToken(zigVer))
	if strings.TrimSpace(opts.FallbackKey) != "" {
		validFB, err := ValidateManifestKey(opts.FallbackKey)
		if err != nil {
			return "", "", err
		}
		fallback = validFB
	}
	if strings.TrimSpace(opts.Key) != "" {
		validKey, err := ValidateManifestKey(opts.Key)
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

// PackDirectory creates a deterministic gzip-compressed tar archive of srcDir
// and returns its SHA-256 hex digest, compressed byte size, and file count.
func PackDirectory(srcDir, outPath string) (string, int64, int, error) {
	info, err := os.Stat(srcDir)
	if err != nil {
		return "", 0, 0, err
	}
	if !info.IsDir() {
		return "", 0, 0, fmt.Errorf("%w: cache dir %s is not a directory", ErrInvalid, srcDir)
	}
	type fileItem struct {
		abs  string
		rel  string
		mode int64
		size int64
	}
	var items []fileItem
	err = filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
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
		st, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(srcDir, path)
		if relErr != nil {
			return relErr
		}
		items = append(items, fileItem{
			abs:  path,
			rel:  filepath.ToSlash(rel),
			mode: int64(st.Mode().Perm()),
			size: st.Size(),
		})
		return nil
	})
	if err != nil {
		return "", 0, 0, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].rel < items[j].rel })

	outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, 0, err
	}
	cleanupOut := func() {
		_ = outFile.Close()
		_ = os.Remove(outPath)
	}
	hasher := sha256.New()
	cw := &countingWriter{}
	mw := io.MultiWriter(outFile, hasher, cw)
	gw, err := gzip.NewWriterLevel(mw, gzip.BestSpeed)
	if err != nil {
		cleanupOut()
		return "", 0, 0, err
	}
	tw := tar.NewWriter(gw)
	for _, it := range items {
		hdr := &tar.Header{
			Name:    it.rel,
			Mode:    it.mode,
			Size:    it.size,
			ModTime: time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			cleanupOut()
			return "", 0, 0, err
		}
		f, openErr := os.Open(it.abs)
		if openErr != nil {
			_ = tw.Close()
			_ = gw.Close()
			cleanupOut()
			return "", 0, 0, openErr
		}
		if _, cpErr := io.CopyN(tw, f, it.size); cpErr != nil {
			_ = f.Close()
			_ = tw.Close()
			_ = gw.Close()
			cleanupOut()
			return "", 0, 0, cpErr
		}
		_ = f.Close()
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		cleanupOut()
		return "", 0, 0, err
	}
	if err := gw.Close(); err != nil {
		cleanupOut()
		return "", 0, 0, err
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(outPath)
		return "", 0, 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), cw.n, len(items), nil
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// UnpackArchiveVerified verifies tarGzPath SHA-256 equals expectedSHA, then
// safely extracts regular files into destDir without path traversal or symlink escapes.
func UnpackArchiveVerified(tarGzPath, expectedSHA, destDir string) (int, error) {
	digest, err := ValidateDigest(expectedSHA)
	if err != nil {
		return 0, err
	}
	f, err := os.Open(tarGzPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return 0, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != digest {
		return 0, fmt.Errorf("%w: archive sha256 %s != expected %s", ErrCorruptObject, got, digest)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return 0, err
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return 0, err
	}
	gr, err := gzip.NewReader(f)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid gzip archive: %v", ErrCorruptObject, err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	var totalExtracted int64
	filesCount := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return filesCount, fmt.Errorf("%w: invalid tar stream: %v", ErrCorruptObject, err)
		}
		targetPath, ok := safeArchiveTarget(cleanDest, hdr.Name)
		if !ok {
			return filesCount, fmt.Errorf("%w: unsafe archive entry %q", ErrCorruptObject, hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return filesCount, err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || totalExtracted+hdr.Size > maxExtractedArchiveBytes {
				return filesCount, ErrTooLarge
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
			return filesCount, fmt.Errorf("%w: unsupported archive entry type %q for %s", ErrCorruptObject, hdr.Typeflag, hdr.Name)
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
		return fmt.Errorf("%w: truncated tar entry %s", ErrCorruptObject, dst)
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

// PrefetchZigCache downloads and unpacks the warm Zig cache into opts.CacheDir.
// It is strictly fail-open: offline servers, 404 misses, or corrupt blobs never
// return a fatal build error.
func PrefetchZigCache(ctx context.Context, client *Client, opts ZigSyncOptions) SyncResult {
	start := time.Now()
	res := SyncResult{Operation: "prefetch", Repository: opts.Repository}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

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
	primaryKey, fallbackKey, err := ResolveZigManifestKeys(opts)
	if err != nil {
		res.FailOpen = true
		res.Warning = err.Error()
		return res
	}
	res.Key = primaryKey

	manifest, err := client.GetManifest(ctx, owner, repo, primaryKey)
	if err != nil && errors.Is(err, ErrNotFound) && fallbackKey != "" && fallbackKey != primaryKey {
		manifest, err = client.GetManifest(ctx, owner, repo, fallbackKey)
		if err == nil {
			res.FallbackUsed = true
			res.Key = fallbackKey
		}
	}
	if err != nil {
		res.FailOpen = true
		if errors.Is(err, ErrCorruptObject) {
			res.Corrupt = true
		}
		res.Warning = fmt.Sprintf("cache prefetch miss/fail-open (%s): %v", res.Key, err)
		return res
	}

	tmpArchive, err := os.CreateTemp("", "ra8-zig-prefetch-*.tar.gz")
	if err != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("create prefetch temp file: %v", err)
		return res
	}
	tmpPath := tmpArchive.Name()
	_ = tmpArchive.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	n, err := client.GetBlobToFile(ctx, owner, repo, manifest.BlobSHA256, tmpPath)
	if err != nil {
		res.FailOpen = true
		if errors.Is(err, ErrCorruptObject) || errors.Is(err, ErrDigestMismatch) {
			res.Corrupt = true
		}
		res.Warning = fmt.Sprintf("cache blob fetch fail-open (%s): %v", manifest.BlobSHA256, err)
		return res
	}
	files, err := UnpackArchiveVerified(tmpPath, manifest.BlobSHA256, opts.CacheDir)
	if err != nil {
		res.FailOpen = true
		res.Corrupt = true
		res.Warning = fmt.Sprintf("cache unpack fail-open (%s): %v", manifest.BlobSHA256, err)
		return res
	}
	res.Hit = true
	res.BlobSHA256 = manifest.BlobSHA256
	res.BytesTransferred = n
	res.FilesProcessed = files
	return res
}

// SyncZigCache packs opts.CacheDir and uploads it to the remote cache if changed.
// It is strictly fail-open so cache server outages never fail CI jobs.
func SyncZigCache(ctx context.Context, client *Client, opts ZigSyncOptions) SyncResult {
	start := time.Now()
	res := SyncResult{Operation: "sync", Repository: opts.Repository}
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
	primaryKey, fallbackKey, err := ResolveZigManifestKeys(opts)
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

	tmpArchive, err := os.CreateTemp("", "ra8-zig-sync-*.tar.gz")
	if err != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("create sync temp file: %v", err)
		return res
	}
	tmpPath := tmpArchive.Name()
	_ = tmpArchive.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	shaHex, sizeBytes, filesCount, err := PackDirectory(opts.CacheDir, tmpPath)
	if err != nil {
		res.FailOpen = true
		res.Warning = fmt.Sprintf("pack Zig cache fail-open: %v", err)
		return res
	}
	if filesCount == 0 {
		res.Skipped = true
		res.Warning = "Zig cache directory empty; skipping upload"
		return res
	}
	res.BlobSHA256 = shaHex
	res.FilesProcessed = filesCount

	exists, hErr := client.HeadBlob(ctx, owner, repo, shaHex)
	if hErr == nil && exists {
		if existing, mErr := client.GetManifest(ctx, owner, repo, primaryKey); mErr == nil && existing.BlobSHA256 == shaHex {
			res.Unchanged = true
			return res
		}
	} else {
		if _, err := client.PutBlobFile(ctx, owner, repo, shaHex, tmpPath); err != nil {
			res.FailOpen = true
			res.Warning = fmt.Sprintf("cache blob upload fail-open: %v", err)
			return res
		}
		res.BytesTransferred = sizeBytes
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
	m := Manifest{
		BlobSHA256: shaHex,
		SizeBytes:  sizeBytes,
		OS:         osName,
		Arch:       arch,
		ZigVersion: zigVer,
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
	return res
}
