// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package materialize implements Stage 1 of the RFC 0002 section 1.4 two-stage
// hash-verified --test-only protocol: validating 40-hex candidate SHAs, fetching
// archives strictly from Layer-1 cache or https://github.com/bsikar/<repo>,
// hard-failing on Zig multihash mismatch before extraction, extracting verified
// trees for Zig 0.17.0 --fork=<path>, and emitting dep-receipt.json so Stage 2
// runs 100% offline with zero git working-tree mutation.
package materialize

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/klauspost/compress/zstd"
)

const (
	defaultGitHubBaseURL    = "https://github.com"
	maxCandidateArchiveSize = 256 << 20 // 256 MiB
	maxExtractedBytes       = 1 << 30   // 1 GiB
	maxExtractedFiles       = 50000
	maxExtractedEntries     = 100000
	maxZstdDecoderWindow    = 128 << 20
	maxArchiveRedirects     = 3
)

var (
	// ErrInvalidCandidate indicates malformed SHA, repo, optimize mode, or hash input.
	ErrInvalidCandidate = errors.New("materialize: invalid candidate specification")
	// ErrZigHashMismatch indicates the fetched archive did not match the expected Zig hash.
	ErrZigHashMismatch = errors.New("materialize: computed Zig package hash does not match expected hash")
	// ErrUnsafeArchive indicates path traversal, symlink escape, or oversized archive contents.
	ErrUnsafeArchive = errors.New("materialize: archive contains unsafe or unsupported entry")

	sha40HexPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	zigHashPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{4,199}$`)
	namePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

	allowedRepos = map[string]bool{
		"ra8-emulator":     true,
		"fw-rpc":           true,
		"ra8-target-model": true,
	}
)

// CandidateSpec describes one candidate repository archive to verify and extract.
type CandidateSpec struct {
	Name            string
	Repo            string
	Commit          string
	ExpectedZigHash string
}

// Options configures Stage-1 dependency materialization and Stage-2 command generation.
type Options struct {
	Candidates     []CandidateSpec
	SystemDir      string
	CandidateDir   string
	ReceiptPath    string
	EmuOptimize    string
	BuildFile      string
	CacheClient    *cache.Client
	ZigBinary      string
	HTTPClient     *http.Client
	HTTPBaseURL    string // empty in production (defaults strictly to https://github.com)
	ComputeZigHash func(ctx context.Context, archivePath string) (string, error)
	Now            func() time.Time
}

// MaterializedCandidate records the cryptographically verified provenance of one fork tree.
type MaterializedCandidate struct {
	Name            string `json:"name"`
	Repo            string `json:"repo"`
	Commit          string `json:"commit"`
	ExpectedZigHash string `json:"expected_zig_hash"`
	VerifiedZigHash string `json:"verified_zig_hash"`
	ArchiveSHA256   string `json:"archive_sha256"`
	Source          string `json:"source"`
	ForkPath        string `json:"fork_path"`
	FilesExtracted  int    `json:"files_extracted"`
}

// Receipt is emitted as dep-receipt.json after Stage 1 passes hash verification.
type Receipt struct {
	SchemaVersion int                     `json:"schema_version"`
	GeneratedAt   time.Time               `json:"generated_at"`
	SystemPkgDir  string                  `json:"system_pkg_dir"`
	EmuOptimize   string                  `json:"emu_optimize"`
	Candidates    []MaterializedCandidate `json:"candidates"`
	Stage2Args    []string                `json:"stage2_args"`
}

// Validate checks that c carries a strictly valid 40-hex commit SHA, an
// allowlisted bsikar/* repository name, and a well-formed expected Zig hash.
func (c CandidateSpec) Validate() (CandidateSpec, error) {
	norm := CandidateSpec{
		Name:            strings.TrimSpace(c.Name),
		Repo:            strings.TrimSpace(c.Repo),
		Commit:          strings.ToLower(strings.TrimSpace(c.Commit)),
		ExpectedZigHash: strings.TrimSpace(c.ExpectedZigHash),
	}
	if !allowedRepos[norm.Repo] {
		return CandidateSpec{}, fmt.Errorf("%w: repository %q is not allowlisted (allowed: ra8-emulator, fw-rpc, ra8-target-model)", ErrInvalidCandidate, norm.Repo)
	}
	if norm.Name == "" {
		norm.Name = norm.Repo
	}
	if !namePattern.MatchString(norm.Name) || strings.Contains(norm.Name, "..") {
		return CandidateSpec{}, fmt.Errorf("%w: invalid candidate name %q", ErrInvalidCandidate, norm.Name)
	}
	if !sha40HexPattern.MatchString(norm.Commit) {
		return CandidateSpec{}, fmt.Errorf("%w: commit %q must be a 40-character lowercase hex SHA", ErrInvalidCandidate, c.Commit)
	}
	if !zigHashPattern.MatchString(norm.ExpectedZigHash) || strings.Contains(norm.ExpectedZigHash, "..") {
		return CandidateSpec{}, fmt.Errorf("%w: invalid expected Zig package hash %q", ErrInvalidCandidate, c.ExpectedZigHash)
	}
	return norm, nil
}

// ArchiveURL constructs the pinned GitHub tarball URL for an allowlisted bsikar repo.
func ArchiveURL(baseURL, repo, commit string) (string, error) {
	if !allowedRepos[repo] {
		return "", fmt.Errorf("%w: repository %q is not allowlisted", ErrInvalidCandidate, repo)
	}
	normCommit := strings.ToLower(strings.TrimSpace(commit))
	if !sha40HexPattern.MatchString(normCommit) {
		return "", fmt.Errorf("%w: commit %q must be 40-hex SHA", ErrInvalidCandidate, commit)
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = defaultGitHubBaseURL
	}
	return fmt.Sprintf("%s/bsikar/%s/archive/%s.tar.gz", base, repo, normCommit), nil
}

// ValidateOptimize validates -Demu-optimize mode for compile-once / --test-only builds.
func ValidateOptimize(mode string) (string, error) {
	trimmed := strings.TrimSpace(mode)
	if trimmed == "" {
		return "ReleaseSafe", nil
	}
	switch trimmed {
	case "ReleaseFast", "ReleaseSafe":
		return trimmed, nil
	default:
		return "", fmt.Errorf("%w: unsupported emu_optimize %q (want ReleaseFast or ReleaseSafe)", ErrInvalidCandidate, mode)
	}
}

// BuildStage2Args returns the strictly offline Zig 0.17.0 Stage-2 build command
// arguments using --system <systemPkgDir> and --fork=<candidatePath>.
func BuildStage2Args(buildFile, systemPkgDir, emuOptimize string, candidates []MaterializedCandidate) []string {
	if strings.TrimSpace(buildFile) == "" {
		buildFile = "tools/eil_harness/build.zig"
	}
	args := []string{
		"build",
		"--build-file", buildFile,
		"--system", systemPkgDir,
	}
	for _, cand := range candidates {
		args = append(args, "--fork="+cand.ForkPath)
	}
	args = append(args, "-Demu-optimize="+emuOptimize)
	return args
}

// Materialize executes Stage 1: validates all candidate specs, downloads archives
// from Layer-1 cache or https://github.com/bsikar/<repo>/archive/<sha>.tar.gz,
// verifies Zig multihashes before extraction, unpacks verified candidate trees
// for --fork, and writes dep-receipt.json.
func Materialize(ctx context.Context, opts Options) (Receipt, error) {
	if len(opts.Candidates) == 0 {
		return Receipt{}, fmt.Errorf("%w: at least one candidate specification is required", ErrInvalidCandidate)
	}
	optMode, err := ValidateOptimize(opts.EmuOptimize)
	if err != nil {
		return Receipt{}, err
	}
	sysDir := strings.TrimSpace(opts.SystemDir)
	if sysDir == "" {
		return Receipt{}, fmt.Errorf("%w: system directory is required", ErrInvalidCandidate)
	}
	candDir := strings.TrimSpace(opts.CandidateDir)
	if candDir == "" {
		return Receipt{}, fmt.Errorf("%w: candidate output directory is required", ErrInvalidCandidate)
	}
	absSysDir, err := filepath.Abs(sysDir)
	if err != nil {
		return Receipt{}, err
	}
	absCandDir, err := filepath.Abs(candDir)
	if err != nil {
		return Receipt{}, err
	}
	sysPkgDir := filepath.Join(absSysDir, "p")
	if err := os.MkdirAll(sysPkgDir, 0o755); err != nil {
		return Receipt{}, fmt.Errorf("create system package dir: %w", err)
	}
	if err := os.MkdirAll(absCandDir, 0o755); err != nil {
		return Receipt{}, fmt.Errorf("create candidate dir: %w", err)
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = newArchiveHTTPClient()
	}
	zigBin := strings.TrimSpace(opts.ZigBinary)
	if zigBin == "" {
		zigBin = "zig"
	}
	hashFn := opts.ComputeZigHash
	if hashFn == nil {
		hashFn = func(callCtx context.Context, archivePath string) (string, error) {
			return computeZigFetchHash(callCtx, zigBin, archivePath)
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	// Validate all candidates upfront before touching the network or disk.
	normCandidates := make([]CandidateSpec, 0, len(opts.Candidates))
	seenNames := make(map[string]bool, len(opts.Candidates))
	for _, raw := range opts.Candidates {
		norm, vErr := raw.Validate()
		if vErr != nil {
			return Receipt{}, vErr
		}
		if seenNames[norm.Name] {
			return Receipt{}, fmt.Errorf("%w: duplicate candidate name %q", ErrInvalidCandidate, norm.Name)
		}
		seenNames[norm.Name] = true
		normCandidates = append(normCandidates, norm)
	}

	results := make([]MaterializedCandidate, 0, len(normCandidates))
	for _, cand := range normCandidates {
		mc, mErr := materializeOne(ctx, cand, absCandDir, opts.HTTPBaseURL, httpClient, opts.CacheClient, hashFn)
		if mErr != nil {
			return Receipt{}, mErr
		}
		results = append(results, mc)
	}

	receipt := Receipt{
		SchemaVersion: 1,
		GeneratedAt:   nowFn().UTC(),
		SystemPkgDir:  sysPkgDir,
		EmuOptimize:   optMode,
		Candidates:    results,
		Stage2Args:    BuildStage2Args(opts.BuildFile, sysPkgDir, optMode, results),
	}

	if strings.TrimSpace(opts.ReceiptPath) != "" {
		if err := writeReceiptAtomic(opts.ReceiptPath, receipt); err != nil {
			return Receipt{}, err
		}
	}
	return receipt, nil
}

func materializeOne(
	ctx context.Context,
	cand CandidateSpec,
	absCandDir string,
	httpBaseURL string,
	httpClient *http.Client,
	cacheClient *cache.Client,
	hashFn func(context.Context, string) (string, error),
) (MaterializedCandidate, error) {
	tmpDir, err := os.MkdirTemp("", "ra8-materialize-"+cand.Name+"-*")
	if err != nil {
		return MaterializedCandidate{}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	rawPath := filepath.Join(tmpDir, cand.Name+".download")
	var source string
	var archiveSHA string
	var fetched bool

	// Try Layer-1 shared immutable package cache first when configured.
	if cacheClient != nil {
		if _, shaHex, dlErr := cacheClient.GetSharedPkgToFile(ctx, cand.ExpectedZigHash, "", rawPath); dlErr == nil {
			source = "layer1-cache:" + cand.ExpectedZigHash
			archiveSHA = shaHex
			fetched = true
		}
	}
	if !fetched {
		rawURL, urlErr := ArchiveURL(httpBaseURL, cand.Repo, cand.Commit)
		if urlErr != nil {
			return MaterializedCandidate{}, urlErr
		}
		shaHex, dlErr := downloadArchive(ctx, httpClient, rawURL, rawPath)
		if dlErr != nil {
			return MaterializedCandidate{}, fmt.Errorf("fetch %s: %w", rawURL, dlErr)
		}
		source = rawURL
		archiveSHA = shaHex
	}

	// Zig 0.17.0 `zig fetch <path>` selects gzip vs zstd strictly from the
	// filename extension; match the archive magic bytes before invoking hashFn.
	ext, err := detectArchiveExtension(rawPath)
	if err != nil {
		return MaterializedCandidate{}, err
	}
	tmpPath := filepath.Join(tmpDir, cand.Name+ext)
	if err := os.Rename(rawPath, tmpPath); err != nil {
		return MaterializedCandidate{}, err
	}

	// Stage-1 cryptographic gate: hard-fail BEFORE extracting if Zig hash disagrees.
	gotHash, err := hashFn(ctx, tmpPath)
	if err != nil {
		return MaterializedCandidate{}, fmt.Errorf("compute Zig hash for %s (%s): %w", cand.Repo, cand.Commit, err)
	}
	gotHash = strings.TrimSpace(gotHash)
	if gotHash != cand.ExpectedZigHash {
		return MaterializedCandidate{}, fmt.Errorf("%w: %s@%s computed %q != expected %q",
			ErrZigHashMismatch, cand.Repo, cand.Commit, gotHash, cand.ExpectedZigHash)
	}

	forkPath := filepath.Join(absCandDir, cand.Name)
	stageDir, err := os.MkdirTemp(absCandDir, ".stage-"+cand.Name+"-*")
	if err != nil {
		return MaterializedCandidate{}, err
	}
	extracted, err := extractArchiveStripSingleRoot(tmpPath, stageDir)
	if err != nil {
		_ = os.RemoveAll(stageDir)
		return MaterializedCandidate{}, err
	}
	_ = os.RemoveAll(forkPath)
	if err := os.Rename(stageDir, forkPath); err != nil {
		_ = os.RemoveAll(stageDir)
		return MaterializedCandidate{}, err
	}

	return MaterializedCandidate{
		Name:            cand.Name,
		Repo:            cand.Repo,
		Commit:          cand.Commit,
		ExpectedZigHash: cand.ExpectedZigHash,
		VerifiedZigHash: gotHash,
		ArchiveSHA256:   archiveSHA,
		Source:          source,
		ForkPath:        forkPath,
		FilesExtracted:  extracted,
	}, nil
}

func newArchiveHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       60 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxArchiveRedirects {
				return errors.New("materialize: too many archive redirects")
			}
			if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("materialize: refused HTTPS-to-HTTP redirect downgrade")
			}
			req.Header.Del("Authorization")
			return nil
		},
	}
}

func downloadArchive(ctx context.Context, client *http.Client, rawURL, dstPath string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "ra8-ci-materialize/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("HTTP %d downloading candidate archive", resp.StatusCode)
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	n, cpErr := io.Copy(io.MultiWriter(out, hasher), io.LimitReader(resp.Body, maxCandidateArchiveSize+1))
	closeErr := out.Close()
	if cpErr != nil {
		return "", cpErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if n > maxCandidateArchiveSize {
		return "", fmt.Errorf("%w: archive exceeds %d bytes", ErrUnsafeArchive, maxCandidateArchiveSize)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func computeZigFetchHash(ctx context.Context, zigBin, archivePath string) (string, error) {
	tmpCache, err := os.MkdirTemp("", "ra8-zig-fetch-hash-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpCache) }()

	cmd := exec.CommandContext(ctx, zigBin, "fetch", archivePath)
	cmd.Env = append(os.Environ(), "ZIG_GLOBAL_CACHE_DIR="+tmpCache)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("zig fetch failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

func extractArchiveStripSingleRoot(archivePath, destDir string) (int, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	br := bufio.NewReader(f)
	peek, err := br.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, fmt.Errorf("%w: peek archive: %v", ErrUnsafeArchive, err)
	}
	var stream io.Reader
	var closeStream func()
	switch {
	case len(peek) >= 4 && bytes.Equal(peek[:4], []byte{0x28, 0xB5, 0x2F, 0xFD}):
		zr, zErr := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxZstdDecoderWindow))
		if zErr != nil {
			return 0, fmt.Errorf("%w: zstd decode: %v", ErrUnsafeArchive, zErr)
		}
		stream = zr
		closeStream = zr.Close
	case len(peek) >= 2 && peek[0] == 0x1F && peek[1] == 0x8B:
		gr, gErr := gzip.NewReader(br)
		if gErr != nil {
			return 0, fmt.Errorf("%w: gzip decode: %v", ErrUnsafeArchive, gErr)
		}
		stream = gr
		closeStream = func() { _ = gr.Close() }
	default:
		return 0, fmt.Errorf("%w: unsupported archive compression header", ErrUnsafeArchive)
	}
	defer closeStream()

	rawStage, err := os.MkdirTemp(filepath.Dir(destDir), ".raw-extract-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(rawStage) }()

	tr := tar.NewReader(stream)
	var totalBytes int64
	fileCount := 0
	entryCount := 0
	topEntries := make(map[string]bool)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("%w: tar read: %v", ErrUnsafeArchive, err)
		}
		entryCount++
		if entryCount > maxExtractedEntries {
			return 0, fmt.Errorf("%w: archive exceeds max tar entries (%d)", ErrUnsafeArchive, maxExtractedEntries)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		cleanRel, ok := safeRelativePath(hdr.Name)
		if !ok {
			return 0, fmt.Errorf("%w: unsafe tar path %q", ErrUnsafeArchive, hdr.Name)
		}
		topSeg := strings.SplitN(cleanRel, "/", 2)[0]
		topEntries[topSeg] = true

		target := filepath.Join(rawStage, filepath.FromSlash(cleanRel))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return 0, err
			}
		case tar.TypeReg:
			if fileCount >= maxExtractedFiles {
				return 0, fmt.Errorf("%w: archive exceeds max extracted files (%d)", ErrUnsafeArchive, maxExtractedFiles)
			}
			if hdr.Size < 0 || hdr.Size > maxExtractedBytes-totalBytes {
				return 0, fmt.Errorf("%w: archive exceeds max extracted bytes", ErrUnsafeArchive)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return 0, err
			}
			mode := os.FileMode(hdr.Mode) & 0o755
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return 0, err
			}
			n, cpErr := io.CopyN(out, tr, hdr.Size)
			clErr := out.Close()
			if cpErr != nil || clErr != nil || n != hdr.Size {
				return 0, fmt.Errorf("%w: truncated entry %q", ErrUnsafeArchive, hdr.Name)
			}
			totalBytes += hdr.Size
			fileCount++
		default:
			return 0, fmt.Errorf("%w: unsupported tar entry type %q for %q", ErrUnsafeArchive, hdr.Typeflag, hdr.Name)
		}
	}

	if fileCount == 0 {
		return 0, fmt.Errorf("%w: archive contains no regular files", ErrUnsafeArchive)
	}

	// GitHub tarballs wrap files in a single <repo>-<sha>/ top directory; strip it
	// so Zig --fork=<destDir> finds build.zig.zon directly at the root.
	srcRoot := rawStage
	if len(topEntries) == 1 {
		var single string
		for k := range topEntries {
			single = k
		}
		candidate := filepath.Join(rawStage, single)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			srcRoot = candidate
		}
	}
	if err := os.RemoveAll(destDir); err != nil {
		return 0, err
	}
	if err := os.Rename(srcRoot, destDir); err != nil {
		return 0, err
	}
	return fileCount, nil
}

func safeRelativePath(name string) (string, bool) {
	if strings.Contains(name, "\x00") {
		return "", false
	}
	trimmed := strings.TrimPrefix(name, "./")
	trimmed = strings.TrimSuffix(trimmed, "/")
	cleaned := filepath.ToSlash(filepath.Clean(trimmed))
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

func writeReceiptAtomic(path string, r Receipt) error {
	sort.Slice(r.Candidates, func(i, j int) bool { return r.Candidates[i].Name < r.Candidates[j].Name })
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dep-receipt-*")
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

func detectArchiveExtension(archivePath string) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var hdr [4]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", err
	}
	if n >= 4 && bytes.Equal(hdr[:4], []byte{0x28, 0xB5, 0x2F, 0xFD}) {
		return ".tar.zst", nil
	}
	if n >= 2 && hdr[0] == 0x1F && hdr[1] == 0x8B {
		return ".tar.gz", nil
	}
	return "", fmt.Errorf("%w: unrecognized archive compression header", ErrUnsafeArchive)
}
