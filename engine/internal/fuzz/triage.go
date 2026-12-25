// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package fuzz

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxArtifactAttachBytes = 8 << 20
	maxSignatureFrames     = 5
)

var (
	reHexAddr      = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	reTimestamp    = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?Z?`)
	reTempPath     = regexp.MustCompile(`/(?:tmp|var/tmp)/[^\s/:]+/`)
	rePID          = regexp.MustCompile(`\bpid[=:]\s*\d+\b`)
	reFramePrefix  = regexp.MustCompile(`^\s*(?:#\d+|at\s+|\d+:\s+)`)
	reThreadPrefix = regexp.MustCompile(`\bthread \d+ panic:\s*`)
)

// TargetKind identifies the fuzzing harness driving a target.
type TargetKind string

const (
	TargetFirmwareZig TargetKind = "firmware-zig"
	TargetEmulator    TargetKind = "emulator"
)

// CrashArtifact represents a triaged fuzzing crash with a deterministic
// deduplication signature and optional minimized reproducer and .ra8trace.
type CrashArtifact struct {
	TargetName      string     `json:"target_name"`
	TargetKind      TargetKind `json:"target_kind"`
	Repo            string     `json:"repo"`
	CommitSHA       string     `json:"commit_sha"`
	RunID           string     `json:"run_id"`
	FaultKind       string     `json:"fault_kind"`
	SummaryLine     string     `json:"summary_line"`
	Frames          []string   `json:"frames,omitempty"`
	Signature       string     `json:"signature"`
	RawLog          string     `json:"raw_log"`
	ReproducerPath  string     `json:"reproducer_path,omitempty"`
	ReproducerBytes []byte     `json:"-"`
	TracePath       string     `json:"trace_path,omitempty"`
	TraceBytes      []byte     `json:"-"`
}

// SignatureMarker returns the canonical bracketed marker embedded in YouTrack
// issues so subsequent fuzz runs can deduplicate without ambiguity.
func (c CrashArtifact) SignatureMarker() string {
	return "[fuzz-sig:" + c.Signature + "]"
}

// ParseCrash extracts fault classification, normalized stack frames, and a
// deterministic SHA-256 deduplication signature from fuzz output. It returns
// ok=false when logText contains no recognizable crash or fault indicators
// and exitCode == 0.
func ParseCrash(
	targetName string,
	kind TargetKind,
	repo string,
	commitSHA string,
	runID string,
	exitCode int,
	logText string,
	reproducerPath string,
	tracePath string,
) (CrashArtifact, bool, error) {
	trimmedLog := strings.TrimSpace(logText)
	faultKind, summaryLine, frames := extractFaultAndFrames(trimmedLog)
	if exitCode == 0 && faultKind == "" {
		return CrashArtifact{}, false, nil
	}
	if faultKind == "" {
		faultKind = "NonZeroExit"
	}
	if summaryLine == "" {
		summaryLine = firstNonEmptyLine(trimmedLog)
		if summaryLine == "" {
			summaryLine = fmt.Sprintf("fuzz target %s exited with status %d", targetName, exitCode)
		}
	}

	normSummary := normalizeCrashLine(summaryLine)
	sig := computeSignature(kind, faultKind, normSummary, frames)

	artifact := CrashArtifact{
		TargetName:     targetName,
		TargetKind:     kind,
		Repo:           repo,
		CommitSHA:      commitSHA,
		RunID:          runID,
		FaultKind:      faultKind,
		SummaryLine:    strings.TrimSpace(summaryLine),
		Frames:         frames,
		Signature:      sig,
		RawLog:         trimmedLog,
		ReproducerPath: reproducerPath,
		TracePath:      tracePath,
	}

	if reproducerPath != "" {
		data, err := readBoundedArtifact(reproducerPath)
		if err != nil {
			return CrashArtifact{}, false, fmt.Errorf("read reproducer %s: %w", reproducerPath, err)
		}
		artifact.ReproducerBytes = data
	}
	if tracePath != "" {
		data, err := readBoundedArtifact(tracePath)
		if err != nil {
			return CrashArtifact{}, false, fmt.Errorf("read trace %s: %w", tracePath, err)
		}
		artifact.TraceBytes = data
	}
	return artifact, true, nil
}

// computeSignature computes a deterministic deduplication token for a crash.
func computeSignature(kind TargetKind, faultKind, normalizedSummary string, frames []string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "kind=%s\nfault=%s\nsummary=%s\n", kind, faultKind, normalizedSummary)
	limit := len(frames)
	if limit > maxSignatureFrames {
		limit = maxSignatureFrames
	}
	for i := 0; i < limit; i++ {
		_, _ = fmt.Fprintf(h, "frame[%d]=%s\n", i, frames[i])
	}
	sum := h.Sum(nil)
	return "ra8fuzz-" + hex.EncodeToString(sum[:8])
}

// normalizeCrashLine strips volatile memory addresses, timestamps, PIDs, and
// temporary directory paths so identical crashes hash to the same signature.
func normalizeCrashLine(line string) string {
	s := strings.TrimSpace(line)
	s = reTimestamp.ReplaceAllString(s, "<ts>")
	s = reTempPath.ReplaceAllString(s, "<tmp>/")
	s = rePID.ReplaceAllString(s, "pid=<pid>")
	s = reHexAddr.ReplaceAllString(s, "0x<addr>")
	s = reThreadPrefix.ReplaceAllString(s, "thread <n> panic: ")
	return strings.Join(strings.Fields(s), " ")
}

func extractFaultAndFrames(logText string) (faultKind string, summary string, frames []string) {
	lines := strings.Split(logText, "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if detected := classifyFaultLine(line); detected != "" && faultKind == "" {
			faultKind = detected
			summary = line
		}
		if isStackFrameLine(line) {
			norm := normalizeCrashLine(line)
			if len(frames) < maxSignatureFrames && norm != "" {
				frames = append(frames, norm)
			}
		}
	}
	return faultKind, summary, frames
}

func classifyFaultLine(line string) string {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "hardfault"):
		return "HardFault"
	case strings.Contains(lower, "memmanage"):
		return "MemManage"
	case strings.Contains(lower, "busfault"):
		return "BusFault"
	case strings.Contains(lower, "usagefault"):
		return "UsageFault"
	case strings.Contains(lower, "addresssanitizer") || strings.Contains(lower, "asan"):
		return "AddressSanitizer"
	case strings.Contains(lower, "panic:"):
		return "Panic"
	case strings.Contains(lower, "assertion failed") || strings.Contains(lower, "reached unreachable"):
		return "Assertion"
	case strings.Contains(lower, "sigsegv") || strings.Contains(lower, "segmentation fault"):
		return "SIGSEGV"
	case strings.Contains(lower, "sigabrt") || strings.Contains(lower, "aborted"):
		return "SIGABRT"
	case strings.Contains(lower, "fuzz crash") || strings.Contains(lower, "crash detected"):
		return "FuzzCrash"
	default:
		return ""
	}
}

func isStackFrameLine(line string) bool {
	if reFramePrefix.MatchString(line) {
		return true
	}
	lower := strings.ToLower(line)
	return strings.Contains(lower, ".zig:") ||
		strings.Contains(lower, ".c:") ||
		strings.Contains(lower, ".s:") ||
		(strings.Contains(lower, "0x") && strings.Contains(lower, " in "))
}

func firstNonEmptyLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func readBoundedArtifact(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("artifact path is not a regular file")
	}
	if info.Size() > maxArtifactAttachBytes {
		return nil, fmt.Errorf("artifact size %d exceeds %d byte limit", info.Size(), maxArtifactAttachBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, errors.New("artifact path changed or is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxArtifactAttachBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxArtifactAttachBytes {
		return nil, fmt.Errorf("artifact size exceeds %d byte limit", maxArtifactAttachBytes)
	}
	return data, nil
}

// discoverCrashFiles inspects artifactDir for a reproducer input and an
// accompanying .ra8trace file produced by ra8_emulator or zig test --fuzz.
func discoverCrashFiles(artifactDir string) (reproducerPath string, tracePath string, err error) {
	entries, err := os.ReadDir(artifactDir)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read crash artifact dir %s: %w", artifactDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		name := entry.Name()
		full := filepath.Join(artifactDir, name)
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".ra8trace") {
			if tracePath == "" {
				tracePath = full
			}
			continue
		}
		if strings.HasPrefix(lower, "crash-") ||
			strings.HasPrefix(lower, "repro") ||
			strings.HasPrefix(lower, "minimized") ||
			strings.HasSuffix(lower, ".bin") ||
			strings.HasSuffix(lower, ".input") {
			if reproducerPath == "" || strings.HasPrefix(lower, "minimized") {
				reproducerPath = full
			}
		}
	}
	return reproducerPath, tracePath, nil
}
