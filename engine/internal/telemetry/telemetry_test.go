// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetry

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestELF32(t *testing.T, textSize, rodataSize, dataSize, bssSize uint32) string {
	t.Helper()
	// Minimal valid little-endian ELF32 with shstrtab + .text + .rodata + .data + .bss.
	shstrtab := "\x00.shstrtab\x00.text\x00.rodata\x00.data\x00.bss\x00"
	offText := strings.Index(shstrtab, ".text")
	offRodata := strings.Index(shstrtab, ".rodata")
	offData := strings.Index(shstrtab, ".data")
	offBSS := strings.Index(shstrtab, ".bss")
	offShstr := strings.Index(shstrtab, ".shstrtab")

	ehdrSize := 52
	shdrOff := uint32(ehdrSize + len(shstrtab))
	const numSections = 6 // null, shstrtab, text, rodata, data, bss
	const shdrSize = 40

	buf := make([]byte, int(shdrOff)+numSections*shdrSize)
	// e_ident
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
	binary.LittleEndian.PutUint16(buf[50:52], 1) // e_shstrndx

	copy(buf[ehdrSize:], shstrtab)

	writeShdr := func(idx int, nameIdx uint32, typ elf.SectionType, flags elf.SectionFlag, offset, size uint32) {
		p := buf[int(shdrOff)+idx*shdrSize:]
		binary.LittleEndian.PutUint32(p[0:4], nameIdx)
		binary.LittleEndian.PutUint32(p[4:8], uint32(typ))
		binary.LittleEndian.PutUint32(p[8:12], uint32(flags))
		binary.LittleEndian.PutUint32(p[16:20], offset)
		binary.LittleEndian.PutUint32(p[20:24], size)
	}
	writeShdr(1, uint32(offShstr), elf.SHT_STRTAB, 0, uint32(ehdrSize), uint32(len(shstrtab)))
	writeShdr(2, uint32(offText), elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0, textSize)
	writeShdr(3, uint32(offRodata), elf.SHT_PROGBITS, elf.SHF_ALLOC, 0, rodataSize)
	writeShdr(4, uint32(offData), elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_WRITE, 0, dataSize)
	writeShdr(5, uint32(offBSS), elf.SHT_NOBITS, elf.SHF_ALLOC|elf.SHF_WRITE, 0, bssSize)

	path := filepath.Join(t.TempDir(), "blink.elf")
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInspectELFAndIngestValidation(t *testing.T) {
	elfPath := buildTestELF32(t, 40960, 4096, 512, 2048)
	sec, sum, err := InspectELF(elfPath)
	if err != nil {
		t.Fatalf("InspectELF: %v", err)
	}
	if sec.TextBytes != 40960 || sec.RodataBytes != 4096 || sec.DataBytes != 512 || sec.BSSBytes != 2048 {
		t.Fatalf("unexpected sections: %+v", sec)
	}
	if sec.FlashBytes != 45568 || sec.RAMBytes != 2560 {
		t.Fatalf("unexpected totals: flash=%d ram=%d", sec.FlashBytes, sec.RAMBytes)
	}
	if len(sum) != 64 {
		t.Fatalf("unexpected sha256 len %d", len(sum))
	}

	req := IngestRequest{
		SchemaVersion: SchemaVersion,
		Repository:    "bsikar/ra8-firmware",
		Branch:        "dev",
		CommitSHA:     strings.Repeat("a", 40),
		PRNumber:      12,
		Samples: []Sample{{
			Source:          SourceFirmware,
			Target:          "ek_ra8d2::blink",
			ELFPath:         "zig-out/arm/blink.elf",
			ELFSHA256:       sum,
			ELFSections:     sec,
			TestDurationMS:  1200,
			EmulatorMIPS:    45.0,
			MCDCCoveragePct: 88.5,
			Provider:        "azure",
			CloudCostUSD:    0.04,
		}},
		PRCosts: []PRCostSample{{
			Provider:        "azure",
			VMRuns:          2,
			DurationSeconds: 180,
			CostUSD:         0.04,
		}},
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}
	if req.PRCosts[0].Tier != 1 {
		t.Fatalf("default azure tier = %d, want 1", req.PRCosts[0].Tier)
	}
}

func TestEvaluateRegressionsThresholds(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	base := Point{
		Repository:      "bsikar/ra8-firmware",
		Source:          SourceFirmware,
		Target:          "ek_ra8d2::blink",
		CommitSHA:       strings.Repeat("1", 40),
		ELFSections:     ELFSections{TextBytes: 9000, RodataBytes: 1000, DataBytes: 0, BSSBytes: 1000, FlashBytes: 10000, RAMBytes: 1000},
		TestDurationMS:  1000,
		EmulatorMIPS:    100.0,
		CommitTimestamp: t0,
		RecordedAt:      t0,
	}
	// +6% flash (>5%), +4% RAM (<=5%), -12% MIPS (>10% drop), +15% duration (>10% slowdown)
	curr := Point{
		Repository:      "bsikar/ra8-firmware",
		Source:          SourceFirmware,
		Target:          "ek_ra8d2::blink",
		CommitSHA:       strings.Repeat("2", 40),
		ELFSections:     ELFSections{TextBytes: 9600, RodataBytes: 1000, DataBytes: 0, BSSBytes: 1040, FlashBytes: 10600, RAMBytes: 1040},
		TestDurationMS:  1150,
		EmulatorMIPS:    88.0,
		CommitTimestamp: t0.Add(time.Minute),
		RecordedAt:      t0.Add(time.Minute),
	}

	alerts := EvaluateRegressions([]Point{curr, base}) // out of order input
	if len(alerts) != 3 {
		t.Fatalf("got %d alerts, want 3 (flash, mips, duration): %+v", len(alerts), alerts)
	}
	metrics := map[string]bool{}
	for _, a := range alerts {
		metrics[a.Metric] = true
	}
	if !metrics["flash_bytes"] || !metrics["emulator_mips"] || !metrics["test_duration_ms"] {
		t.Fatalf("unexpected alert metrics: %+v", alerts)
	}
}

func TestBuildDeltaReportDeterministic(t *testing.T) {
	base := []Point{
		{
			Source: SourceEmulator, Target: "ra8-emulator::suites",
			CommitSHA: strings.Repeat("a", 40), TestDurationMS: 2000, EmulatorMIPS: 50.0, MCDCCoveragePct: 80.0,
		},
		{
			Source: SourceFirmware, Target: "ek_ra8d2::blink",
			CommitSHA:      strings.Repeat("a", 40),
			ELFSections:    ELFSections{TextBytes: 10000, RodataBytes: 2000, DataBytes: 500, BSSBytes: 1500},
			TestDurationMS: 1000, MCDCCoveragePct: 90.0,
		},
	}
	head := []Point{
		{
			Source: SourceFirmware, Target: "ek_ra8d2::blink",
			CommitSHA:      strings.Repeat("b", 40),
			ELFSections:    ELFSections{TextBytes: 11000, RodataBytes: 2000, DataBytes: 500, BSSBytes: 1500},
			TestDurationMS: 1050, MCDCCoveragePct: 91.5,
		},
		{
			Source: SourceEmulator, Target: "ra8-emulator::suites",
			CommitSHA: strings.Repeat("b", 40), TestDurationMS: 1900, EmulatorMIPS: 52.5, MCDCCoveragePct: 81.0,
		},
	}

	r1 := BuildDeltaReport("bsikar/ra8-firmware", "dev", "feat/x", 77, base, head)
	r2 := BuildDeltaReport("bsikar/ra8-firmware", "dev", "feat/x", 77, []Point{base[1], base[0]}, []Point{head[1], head[0]})
	md1 := r1.RenderMarkdown()
	md2 := r2.RenderMarkdown()
	if md1 != md2 {
		t.Fatalf("delta markdown is non-deterministic:\n%s\n---\n%s", md1, md2)
	}
	if !r1.HasAlerts {
		t.Fatalf("expected flash +8%% alert on ek_ra8d2::blink")
	}
	if r1.TotalFlashDelta != 1000 || r1.TotalDurDeltaMS != -50 {
		t.Fatalf("unexpected totals: flash=%d dur=%d", r1.TotalFlashDelta, r1.TotalDurDeltaMS)
	}
	if !strings.Contains(md1, "PR #77 vs `dev`") || !strings.Contains(md1, "+1.50 pp") {
		t.Fatalf("unexpected markdown output:\n%s", md1)
	}
}
