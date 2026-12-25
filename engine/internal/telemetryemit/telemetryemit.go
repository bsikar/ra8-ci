// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package telemetryemit implements the ra8ci:telemetry-emit gate and CLI helper
// that extracts standardized JSON telemetry from ra8-firmware and ra8-emulator runs.
package telemetryemit

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type options struct {
	selftest     bool
	source       string
	target       string
	elfPath      string
	emulatorJSON string
	coverageJSON string
	repo         string
	branch       string
	commit       string
	pr           int
	runID        int64
	provider     string
	costUSD      float64
	durationMS   int64
	mips         float64
	mcdcPct      float64
	outPath      string
}

// Run executes the ra8ci:telemetry-emit gate inside root.
func Run(_ context.Context, root string, args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	opts, code := parseOptions(args, stderr)
	if code != 0 {
		return code
	}
	if opts.selftest {
		return runSelftest(stdout, stderr)
	}
	req, err := buildRequest(root, opts)
	if err != nil {
		fmt.Fprintf(stderr, "telemetry-emit: %v\n", err)
		return 1
	}
	encoded, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "telemetry-emit: encode json: %v\n", err)
		return 1
	}
	encoded = append(encoded, '\n')
	if opts.outPath != "" {
		if err := writeOutputWithinRoot(root, opts.outPath, encoded); err != nil {
			fmt.Fprintf(stderr, "telemetry-emit: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "telemetry-emit: wrote %s (%d bytes)\n", opts.outPath, len(encoded))
		return 0
	}
	_, _ = stdout.Write(encoded)
	return 0
}

func parseOptions(args []string, stderr io.Writer) (options, int) {
	var opts options
	fs := flag.NewFlagSet("telemetry-emit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&opts.selftest, "selftest", false, "run self-test and exit")
	fs.StringVar(&opts.source, "source", telemetry.SourceFirmware, "telemetry source (ra8-firmware|ra8-emulator|ra8-ci)")
	fs.StringVar(&opts.target, "target", "", "target identifier")
	fs.StringVar(&opts.elfPath, "elf", "", "checkout-relative path to ELF binary")
	fs.StringVar(&opts.emulatorJSON, "emulator-json", "", "checkout-relative path to emulator report JSON")
	fs.StringVar(&opts.coverageJSON, "coverage-json", "", "checkout-relative path to MC/DC coverage JSON")
	fs.StringVar(&opts.repo, "repo", "bsikar/ra8-firmware", "repository owner/name")
	fs.StringVar(&opts.branch, "branch", "dev", "git branch")
	fs.StringVar(&opts.commit, "commit", strings.Repeat("0", 40), "40-char commit SHA")
	fs.IntVar(&opts.pr, "pr", 0, "PR number")
	fs.Int64Var(&opts.runID, "run-id", 0, "workflow run ID")
	fs.StringVar(&opts.provider, "provider", "", "runner provider")
	fs.Float64Var(&opts.costUSD, "cost-usd", 0, "cloud cost USD")
	fs.Int64Var(&opts.durationMS, "duration-ms", 0, "test duration in milliseconds")
	fs.Float64Var(&opts.mips, "mips", 0, "emulator MIPS")
	fs.Float64Var(&opts.mcdcPct, "mcdc-pct", 0, "MC/DC coverage percentage")
	fs.StringVar(&opts.outPath, "out", "", "checkout-relative output JSON path")
	if err := fs.Parse(args); err != nil {
		return opts, 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "telemetry-emit: unexpected positional arguments")
		return opts, 2
	}
	if opts.selftest && len(args) != 1 {
		fmt.Fprintln(stderr, "telemetry-emit: --selftest cannot be combined with other options")
		return opts, 2
	}
	if !opts.selftest && strings.TrimSpace(opts.target) == "" {
		fmt.Fprintln(stderr, "telemetry-emit: --target is required")
		return opts, 2
	}
	return opts, 0
}

func buildRequest(root string, opts options) (telemetry.IngestRequest, error) {
	sample := telemetry.Sample{
		Source:          opts.source,
		Target:          opts.target,
		TestDurationMS:  opts.durationMS,
		EmulatorMIPS:    opts.mips,
		MCDCCoveragePct: opts.mcdcPct,
		Provider:        opts.provider,
		CloudCostUSD:    opts.costUSD,
	}
	if opts.elfPath != "" {
		absELF, err := resolveSafePath(root, opts.elfPath)
		if err != nil {
			return telemetry.IngestRequest{}, err
		}
		sec, sum, err := telemetry.InspectELF(absELF)
		if err != nil {
			return telemetry.IngestRequest{}, err
		}
		sample.ELFPath = filepath.ToSlash(opts.elfPath)
		sample.ELFSHA256 = sum
		sample.ELFSections = sec
	}
	if opts.emulatorJSON != "" {
		absEmu, err := resolveSafePath(root, opts.emulatorJSON)
		if err != nil {
			return telemetry.IngestRequest{}, err
		}
		rep, err := telemetry.ParseEmulatorReport(absEmu)
		if err != nil {
			return telemetry.IngestRequest{}, err
		}
		if sample.TestDurationMS == 0 && rep.TestDurationMS > 0 {
			sample.TestDurationMS = rep.TestDurationMS
		}
		if sample.EmulatorMIPS == 0 && rep.EmulatorMIPS > 0 {
			sample.EmulatorMIPS = rep.EmulatorMIPS
		}
		if sample.MCDCCoveragePct == 0 && rep.MCDCCoveragePct > 0 {
			sample.MCDCCoveragePct = rep.MCDCCoveragePct
		}
	}
	if opts.coverageJSON != "" {
		absCov, err := resolveSafePath(root, opts.coverageJSON)
		if err != nil {
			return telemetry.IngestRequest{}, err
		}
		pct, err := telemetry.ParseCoverageReport(absCov)
		if err != nil {
			return telemetry.IngestRequest{}, err
		}
		if sample.MCDCCoveragePct == 0 {
			sample.MCDCCoveragePct = pct
		}
	}

	req := telemetry.IngestRequest{
		SchemaVersion:   telemetry.SchemaVersion,
		Repository:      opts.repo,
		Branch:          opts.branch,
		CommitSHA:       strings.ToLower(strings.TrimSpace(opts.commit)),
		PRNumber:        opts.pr,
		WorkflowRunID:   opts.runID,
		CommitTimestamp: time.Now().UTC(),
		Samples:         []telemetry.Sample{sample},
	}
	if opts.provider != "" && opts.pr > 0 && opts.costUSD > 0 {
		req.PRCosts = []telemetry.PRCostSample{{
			Provider: opts.provider,
			Tier:     telemetry.ProviderTier(opts.provider),
			VMRuns:   1,
			CostUSD:  opts.costUSD,
		}}
	}
	if err := req.Validate(); err != nil {
		return telemetry.IngestRequest{}, err
	}
	return req, nil
}

func pathWithinRoot(rootDir, target string) bool {
	if target == rootDir {
		return true
	}
	sep := string(filepath.Separator)
	if strings.HasSuffix(rootDir, sep) {
		return strings.HasPrefix(target, rootDir)
	}
	return strings.HasPrefix(target, rootDir+sep)
}

func verifyNoSymlinkEscape(absRoot, joined string) error {
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return fmt.Errorf("resolve checkout root: %w", err)
	}
	rel, err := filepath.Rel(absRoot, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path escapes checkout")
	}
	if rel == "." {
		return nil
	}
	cur := absRoot
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if errors.Is(lerr, os.ErrNotExist) {
			break
		}
		if lerr != nil {
			return lerr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path component %q must not be a symlink", part)
		}
		resolved, rerr := filepath.EvalSymlinks(cur)
		if rerr != nil {
			return rerr
		}
		if !pathWithinRoot(realRoot, resolved) {
			return fmt.Errorf("path %q escapes checkout via symlink", part)
		}
	}
	return nil
}

func resolveSafePath(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q must be relative to checkout", rel)
	}
	cleaned := filepath.Clean(rel)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes checkout", rel)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(absRoot, cleaned)
	if !pathWithinRoot(absRoot, joined) {
		return "", fmt.Errorf("path %q escapes checkout", rel)
	}
	if err := verifyNoSymlinkEscape(absRoot, joined); err != nil {
		return "", fmt.Errorf("path %q: %w", rel, err)
	}
	return joined, nil
}

func writeOutputWithinRoot(root, rel string, data []byte) error {
	absOut, err := resolveSafePath(root, rel)
	if err != nil {
		return err
	}
	parent := filepath.Dir(absOut)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("create output parent: %w", err)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	if err := verifyNoSymlinkEscape(absRoot, absOut); err != nil {
		return fmt.Errorf("path %q: %w", rel, err)
	}
	tmp, err := os.CreateTemp(parent, ".telemetry-emit-*")
	if err != nil {
		return fmt.Errorf("create temp output: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp output: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod temp output: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp output: %w", err)
	}
	if err := os.Rename(tmpPath, absOut); err != nil {
		return fmt.Errorf("commit output: %w", err)
	}
	cleanup = false
	return nil
}

func runSelftest(stdout, stderr io.Writer) int {
	tmpDir, err := os.MkdirTemp("", "ra8ci-telemetry-selftest-*")
	if err != nil {
		fmt.Fprintf(stderr, "telemetry-emit selftest: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	elfFile := filepath.Join(tmpDir, "selftest.elf")
	if err := writeSyntheticELF32(elfFile, 2048, 512, 128, 256); err != nil {
		fmt.Fprintf(stderr, "telemetry-emit selftest: %v\n", err)
		return 1
	}
	req, err := buildRequest(tmpDir, options{
		source:     telemetry.SourceFirmware,
		target:     "selftest::blink",
		elfPath:    "selftest.elf",
		repo:       "bsikar/ra8-firmware",
		branch:     "dev",
		commit:     strings.Repeat("a", 40),
		durationMS: 120,
		mips:       42.5,
		mcdcPct:    91.0,
	})
	if err != nil {
		fmt.Fprintf(stderr, "telemetry-emit selftest: %v\n", err)
		return 1
	}
	sec := req.Samples[0].ELFSections
	if sec.FlashBytes != 2688 || sec.RAMBytes != 384 {
		fmt.Fprintf(stderr, "telemetry-emit selftest: unexpected sections %+v\n", sec)
		return 1
	}
	fmt.Fprintln(stdout, "telemetry-emit: selftest ok")
	return 0
}

func writeSyntheticELF32(path string, textSize, rodataSize, dataSize, bssSize uint32) error {
	shstrtab := "\x00.shstrtab\x00.text\x00.rodata\x00.data\x00.bss\x00"
	ehdrSize := 52
	shdrOff := uint32(ehdrSize + len(shstrtab))
	const numSections = 6
	const shdrSize = 40
	buf := make([]byte, int(shdrOff)+numSections*shdrSize)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS32)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_ARM))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint32(buf[32:36], shdrOff)
	binary.LittleEndian.PutUint16(buf[40:42], uint16(ehdrSize))
	binary.LittleEndian.PutUint16(buf[46:48], shdrSize)
	binary.LittleEndian.PutUint16(buf[48:50], numSections)
	binary.LittleEndian.PutUint16(buf[50:52], 1)
	copy(buf[ehdrSize:], shstrtab)

	writeShdr := func(idx int, name string, typ elf.SectionType, flags elf.SectionFlag, offset, size uint32) {
		p := buf[int(shdrOff)+idx*shdrSize:]
		binary.LittleEndian.PutUint32(p[0:4], uint32(strings.Index(shstrtab, name)))
		binary.LittleEndian.PutUint32(p[4:8], uint32(typ))
		binary.LittleEndian.PutUint32(p[8:12], uint32(flags))
		binary.LittleEndian.PutUint32(p[16:20], offset)
		binary.LittleEndian.PutUint32(p[20:24], size)
	}
	writeShdr(1, ".shstrtab", elf.SHT_STRTAB, 0, uint32(ehdrSize), uint32(len(shstrtab)))
	writeShdr(2, ".text", elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0, textSize)
	writeShdr(3, ".rodata", elf.SHT_PROGBITS, elf.SHF_ALLOC, 0, rodataSize)
	writeShdr(4, ".data", elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_WRITE, 0, dataSize)
	writeShdr(5, ".bss", elf.SHT_NOBITS, elf.SHF_ALLOC|elf.SHF_WRITE, 0, bssSize)
	return os.WriteFile(path, buf, 0o600)
}
