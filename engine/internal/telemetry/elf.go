// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetry

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

const (
	maxTelemetryReportBytes = 4 << 20
	maxELFFileBytes         = 256 << 20
)

func addCheckedInt64(a, b int64) (int64, error) {
	if b > math.MaxInt64-a {
		return 0, fmt.Errorf("ELF section size sum overflows int64")
	}
	return a + b, nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("%q changed or is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, maxBytes)
	}
	return raw, nil
}

// InspectELF parses an ELF binary and returns its .text, .rodata, .data,
// .bss sizes (with flash_bytes and ram_bytes totals) and lowercase SHA-256.
func InspectELF(path string) (ELFSections, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return ELFSections{}, "", fmt.Errorf("open ELF %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return ELFSections{}, "", fmt.Errorf("ELF %q must be a regular file", path)
	}
	if info.Size() > maxELFFileBytes {
		return ELFSections{}, "", fmt.Errorf("ELF %q exceeds %d byte limit", path, maxELFFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return ELFSections{}, "", fmt.Errorf("open ELF %q: %w", path, err)
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return ELFSections{}, "", fmt.Errorf("ELF %q changed or is not a regular file", path)
	}

	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, maxELFFileBytes+1))
	if err != nil {
		return ELFSections{}, "", fmt.Errorf("hash ELF %q: %w", path, err)
	}
	if n > maxELFFileBytes {
		return ELFSections{}, "", fmt.Errorf("ELF %q exceeds %d byte limit", path, maxELFFileBytes)
	}
	sum := hex.EncodeToString(hash.Sum(nil))

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ELFSections{}, "", fmt.Errorf("seek ELF %q: %w", path, err)
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		return ELFSections{}, "", fmt.Errorf("parse ELF %q: %w", path, err)
	}
	defer ef.Close()

	var out ELFSections
	for _, sec := range ef.Sections {
		if sec == nil || sec.Type == elf.SHT_NULL || (sec.Flags&elf.SHF_ALLOC) == 0 {
			continue
		}
		if sec.Size == 0 {
			continue
		}
		if sec.Size > math.MaxInt64 {
			return ELFSections{}, "", fmt.Errorf("parse ELF %q: section %q size %d overflows int64", path, sec.Name, sec.Size)
		}
		size := int64(sec.Size)
		name := sec.Name
		switch {
		case sec.Type == elf.SHT_NOBITS || strings.HasPrefix(name, ".bss") || strings.HasPrefix(name, ".tbss"):
			out.BSSBytes, err = addCheckedInt64(out.BSSBytes, size)
		case (sec.Flags&elf.SHF_EXECINSTR) != 0 || strings.HasPrefix(name, ".text"):
			out.TextBytes, err = addCheckedInt64(out.TextBytes, size)
		case (sec.Flags&elf.SHF_WRITE) != 0 || strings.HasPrefix(name, ".data"):
			out.DataBytes, err = addCheckedInt64(out.DataBytes, size)
		default:
			out.RodataBytes, err = addCheckedInt64(out.RodataBytes, size)
		}
		if err != nil {
			return ELFSections{}, "", fmt.Errorf("parse ELF %q: %w", path, err)
		}
	}
	flashSum, err := addCheckedInt64(out.TextBytes, out.RodataBytes)
	if err != nil {
		return ELFSections{}, "", fmt.Errorf("parse ELF %q: %w", path, err)
	}
	if _, err := addCheckedInt64(flashSum, out.DataBytes); err != nil {
		return ELFSections{}, "", fmt.Errorf("parse ELF %q: %w", path, err)
	}
	if _, err := addCheckedInt64(out.DataBytes, out.BSSBytes); err != nil {
		return ELFSections{}, "", fmt.Errorf("parse ELF %q: %w", path, err)
	}
	out.ComputeTotals()
	return out, sum, nil
}

// EmulatorReport represents JSON output emitted by ra8-emulator benchmark or test suites.
type EmulatorReport struct {
	Target          string  `json:"target,omitempty"`
	TestDurationMS  int64   `json:"test_duration_ms,omitempty"`
	DurationMS      int64   `json:"duration_ms,omitempty"`
	TotalDurationMS int64   `json:"total_duration_ms,omitempty"`
	EmulatorMIPS    float64 `json:"emulator_mips,omitempty"`
	MIPS            float64 `json:"mips,omitempty"`
	EffectiveMIPS   float64 `json:"effective_mips,omitempty"`
	MCDCCoveragePct float64 `json:"mcdc_coverage_pct,omitempty"`
}

// ParseEmulatorReport reads an emulator JSON output file and extracts duration, MIPS, and coverage.
func ParseEmulatorReport(path string) (EmulatorReport, error) {
	raw, err := readBoundedRegularFile(path, maxTelemetryReportBytes)
	if err != nil {
		return EmulatorReport{}, fmt.Errorf("read emulator JSON %q: %w", path, err)
	}
	var rep EmulatorReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return EmulatorReport{}, fmt.Errorf("decode emulator JSON %q: %w", path, err)
	}
	if rep.TestDurationMS == 0 && rep.DurationMS > 0 {
		rep.TestDurationMS = rep.DurationMS
	}
	if rep.TestDurationMS == 0 && rep.TotalDurationMS > 0 {
		rep.TestDurationMS = rep.TotalDurationMS
	}
	if rep.EmulatorMIPS == 0 && rep.MIPS > 0 {
		rep.EmulatorMIPS = rep.MIPS
	}
	if rep.EmulatorMIPS == 0 && rep.EffectiveMIPS > 0 {
		rep.EmulatorMIPS = rep.EffectiveMIPS
	}
	return rep, nil
}

// coverageReport represents JSON output emitted by MC/DC coverage tools.
type coverageReport struct {
	MCDCCoveragePct float64 `json:"mcdc_coverage_pct,omitempty"`
	CoveragePct     float64 `json:"coverage_pct,omitempty"`
	Covered         int64   `json:"covered,omitempty"`
	Total           int64   `json:"total,omitempty"`
}

// ParseCoverageReport reads an MC/DC coverage JSON file and resolves the coverage percentage.
func ParseCoverageReport(path string) (float64, error) {
	raw, err := readBoundedRegularFile(path, maxTelemetryReportBytes)
	if err != nil {
		return 0, fmt.Errorf("read coverage JSON %q: %w", path, err)
	}
	var rep coverageReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return 0, fmt.Errorf("decode coverage JSON %q: %w", path, err)
	}
	pct := rep.MCDCCoveragePct
	if pct == 0 && rep.CoveragePct > 0 {
		pct = rep.CoveragePct
	}
	if pct == 0 && rep.Total > 0 {
		if rep.Covered < 0 || rep.Covered > rep.Total {
			return 0, fmt.Errorf("invalid coverage counts in %q: covered=%d total=%d", path, rep.Covered, rep.Total)
		}
		pct = (float64(rep.Covered) / float64(rep.Total)) * 100.0
	}
	if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 || pct > 100 {
		return 0, fmt.Errorf("invalid coverage percentage %v in %q", pct, path)
	}
	return round2(pct), nil
}
