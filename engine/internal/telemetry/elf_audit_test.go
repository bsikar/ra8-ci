// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetry

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildTestELF64WithTextSizes(t *testing.T, text1Size, text2Size uint64) string {
	t.Helper()
	shstrtab := "\x00.shstrtab\x00.text\x00.text.hot\x00"
	offShstr := strings.Index(shstrtab, ".shstrtab")
	offText1 := strings.Index(shstrtab, ".text\x00")
	offText2 := strings.Index(shstrtab, ".text.hot")

	const ehdrSize = 64
	const shdrSize = 64
	const numSections = 4
	shdrOff := uint64(ehdrSize + len(shstrtab))

	buf := make([]byte, int(shdrOff)+numSections*shdrSize)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[40:48], shdrOff)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[58:60], shdrSize)
	binary.LittleEndian.PutUint16(buf[60:62], numSections)
	binary.LittleEndian.PutUint16(buf[62:64], 1)

	copy(buf[ehdrSize:], shstrtab)

	writeShdr := func(idx int, nameIdx uint32, typ elf.SectionType, flags elf.SectionFlag, offset, size uint64) {
		p := buf[int(shdrOff)+idx*shdrSize:]
		binary.LittleEndian.PutUint32(p[0:4], nameIdx)
		binary.LittleEndian.PutUint32(p[4:8], uint32(typ))
		binary.LittleEndian.PutUint64(p[8:16], uint64(flags))
		binary.LittleEndian.PutUint64(p[24:32], offset)
		binary.LittleEndian.PutUint64(p[32:40], size)
	}
	writeShdr(1, uint32(offShstr), elf.SHT_STRTAB, 0, ehdrSize, uint64(len(shstrtab)))
	writeShdr(2, uint32(offText1), elf.SHT_NOBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0, text1Size)
	writeShdr(3, uint32(offText2), elf.SHT_NOBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0, text2Size)

	path := filepath.Join(t.TempDir(), "overflow.elf")
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInspectELFRejectsSectionOverflowAndSymlinks(t *testing.T) {
	// Single section with size > math.MaxInt64 (high bit set).
	p1 := buildTestELF64WithTextSizes(t, uint64(math.MaxInt64)+1, 0)
	if _, _, err := InspectELF(p1); err == nil {
		t.Fatal("expected InspectELF to reject section size > MaxInt64")
	}

	// Two sections whose sum overflows int64.
	p2 := buildTestELF64WithTextSizes(t, uint64(math.MaxInt64)-16, 64)
	if _, _, err := InspectELF(p2); err == nil {
		t.Fatal("expected InspectELF to reject cumulative int64 section sum overflow")
	}

	if runtime.GOOS != "windows" {
		valid := buildTestELF32(t, 128, 64, 32, 16)
		link := filepath.Join(t.TempDir(), "link.elf")
		if err := os.Symlink(valid, link); err != nil {
			t.Fatal(err)
		}
		if _, _, err := InspectELF(link); err == nil {
			t.Fatal("expected InspectELF to reject symlink")
		}
	}
}

func TestParseReportsRejectOversizedAndInvalidCoverage(t *testing.T) {
	dir := t.TempDir()
	oversized := filepath.Join(dir, "huge.json")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte(" "), maxTelemetryReportBytes+32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEmulatorReport(oversized); err == nil {
		t.Fatal("expected ParseEmulatorReport to reject oversized file")
	}
	if _, err := ParseCoverageReport(oversized); err == nil {
		t.Fatal("expected ParseCoverageReport to reject oversized file")
	}

	badCov := filepath.Join(dir, "bad_cov.json")
	for _, payload := range []string{
		`{"covered": 120, "total": 100}`,
		`{"covered": -1, "total": 100}`,
		`{"mcdc_coverage_pct": 150.0}`,
		`{"mcdc_coverage_pct": -5.0}`,
	} {
		if err := os.WriteFile(badCov, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseCoverageReport(badCov); err == nil {
			t.Fatalf("expected ParseCoverageReport to reject %s", payload)
		}
	}

	goodCov := filepath.Join(dir, "good_cov.json")
	if err := os.WriteFile(goodCov, []byte(`{"covered": 85, "total": 100}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pct, err := ParseCoverageReport(goodCov)
	if err != nil || pct != 85.0 {
		t.Fatalf("ParseCoverageReport(good) = (%v, %v), want (85, nil)", pct, err)
	}
}
