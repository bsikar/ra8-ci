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
	"os"
	"strings"
)

// InspectELF parses an ELF binary and returns its .text, .rodata, .data,
// .bss sizes (with flash_bytes and ram_bytes totals) and lowercase SHA-256.
func InspectELF(path string) (ELFSections, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return ELFSections{}, "", fmt.Errorf("open ELF %q: %w", path, err)
	}
	defer f.Close()

	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return ELFSections{}, "", fmt.Errorf("hash ELF %q: %w", path, err)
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
		size := int64(sec.Size)
		if size <= 0 {
			continue
		}
		name := sec.Name
		switch {
		case sec.Type == elf.SHT_NOBITS || strings.HasPrefix(name, ".bss") || strings.HasPrefix(name, ".tbss"):
			out.BSSBytes += size
		case (sec.Flags&elf.SHF_EXECINSTR) != 0 || strings.HasPrefix(name, ".text"):
			out.TextBytes += size
		case (sec.Flags&elf.SHF_WRITE) != 0 || strings.HasPrefix(name, ".data"):
			out.DataBytes += size
		default:
			out.RodataBytes += size
		}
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
	raw, err := os.ReadFile(path)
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
	raw, err := os.ReadFile(path)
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
		pct = (float64(rep.Covered) / float64(rep.Total)) * 100.0
	}
	return round2(pct), nil
}
