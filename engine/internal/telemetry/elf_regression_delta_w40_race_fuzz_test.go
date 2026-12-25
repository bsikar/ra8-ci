// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetry

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// buildMinimalELF32W40 constructs a valid 32-bit little-endian ARM ELF with
// .text, .rodata, .data, .bss, .comment, and .shstrtab sections so InspectELF
// exercises every section classification branch without external toolchains.
func buildMinimalELF32W40(textLen, rodataLen, dataLen, bssLen uint32) []byte {
	shstrtab := []byte("\x00.text\x00.rodata\x00.data\x00.bss\x00.comment\x00.shstrtab\x00")
	nameOff := func(name string) uint32 {
		idx := bytes.Index(shstrtab, append([]byte(name), 0))
		if idx < 0 {
			return 0
		}
		return uint32(idx)
	}

	const (
		ehdrSize = 52
		shdrSize = 40
		shNum    = 7 // NULL, .text, .rodata, .data, .bss, .comment, .shstrtab
		shStrNdx = 6
	)

	textData := bytes.Repeat([]byte{0x00}, int(textLen))
	rodataData := bytes.Repeat([]byte{0x01}, int(rodataLen))
	dataData := bytes.Repeat([]byte{0x02}, int(dataLen))
	commentData := []byte("ra8-test-comment")

	offText := uint32(ehdrSize)
	offRodata := offText + textLen
	offData := offRodata + rodataLen
	offComment := offData + dataLen
	offShstr := offComment + uint32(len(commentData))
	shoff := (offShstr + uint32(len(shstrtab)) + 3) &^ 3

	buf := new(bytes.Buffer)
	// ELF32 Header (52 bytes)
	buf.Write([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1, 0})     // EI_CLASS=32, EI_DATA=LSB, EI_VERSION=1
	buf.Write(make([]byte, 8))                             // EI_PAD
	_ = binary.Write(buf, binary.LittleEndian, uint16(2))  // e_type = ET_EXEC
	_ = binary.Write(buf, binary.LittleEndian, uint16(40)) // e_machine = EM_ARM
	_ = binary.Write(buf, binary.LittleEndian, uint32(1))  // e_version
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))  // e_entry
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))  // e_phoff
	_ = binary.Write(buf, binary.LittleEndian, shoff)      // e_shoff
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))  // e_flags
	_ = binary.Write(buf, binary.LittleEndian, uint16(ehdrSize))
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // e_phentsize
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // e_phnum
	_ = binary.Write(buf, binary.LittleEndian, uint16(shdrSize))
	_ = binary.Write(buf, binary.LittleEndian, uint16(shNum))
	_ = binary.Write(buf, binary.LittleEndian, uint16(shStrNdx))

	buf.Write(textData)
	buf.Write(rodataData)
	buf.Write(dataData)
	buf.Write(commentData)
	buf.Write(shstrtab)
	for uint32(buf.Len()) < shoff {
		buf.WriteByte(0)
	}

	writeShdr := func(name, typ, flags, addr, off, size uint32) {
		_ = binary.Write(buf, binary.LittleEndian, name)
		_ = binary.Write(buf, binary.LittleEndian, typ)
		_ = binary.Write(buf, binary.LittleEndian, flags)
		_ = binary.Write(buf, binary.LittleEndian, addr)
		_ = binary.Write(buf, binary.LittleEndian, off)
		_ = binary.Write(buf, binary.LittleEndian, size)
		_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // sh_link
		_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // sh_info
		_ = binary.Write(buf, binary.LittleEndian, uint32(4)) // sh_addralign
		_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // sh_entsize
	}

	const (
		shtNull     = 0
		shtProgbits = 1
		shtStrtab   = 3
		shtNobits   = 8
		shfWrite    = 1
		shfAlloc    = 2
		shfExec     = 4
	)

	writeShdr(0, shtNull, 0, 0, 0, 0)
	writeShdr(nameOff(".text"), shtProgbits, shfAlloc|shfExec, 0x02000000, offText, textLen)
	writeShdr(nameOff(".rodata"), shtProgbits, shfAlloc, 0x02010000, offRodata, rodataLen)
	writeShdr(nameOff(".data"), shtProgbits, shfAlloc|shfWrite, 0x22000000, offData, dataLen)
	writeShdr(nameOff(".bss"), shtNobits, shfAlloc|shfWrite, 0x22010000, offComment, bssLen)
	writeShdr(nameOff(".comment"), shtProgbits, 0, 0, offComment, uint32(len(commentData)))
	writeShdr(nameOff(".shstrtab"), shtStrtab, 0, 0, offShstr, uint32(len(shstrtab)))

	return buf.Bytes()
}

func TestTelemetryInspectELFAndBoundedReadW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	elfPath := filepath.Join(tmp, "firmware.elf")
	raw := buildMinimalELF32W40(4096, 1024, 256, 512)
	if err := os.WriteFile(elfPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	sec, shaHex, err := InspectELF(elfPath)
	if err != nil {
		t.Fatalf("InspectELF failed: %v", err)
	}
	if len(shaHex) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", shaHex)
	}
	if sec.TextBytes != 4096 || sec.RodataBytes != 1024 || sec.DataBytes != 256 || sec.BSSBytes != 512 {
		t.Fatalf("unexpected ELF sections: %+v", sec)
	}
	if sec.FlashBytes != 4096+1024+256 || sec.RAMBytes != 256+512 {
		t.Fatalf("unexpected totals: %+v", sec)
	}

	// Symlink rejection in readBoundedRegularFile.
	linkPath := filepath.Join(tmp, "link.elf")
	if err := os.Symlink(elfPath, linkPath); err == nil {
		if _, err := readBoundedRegularFile(linkPath, 1<<20); err == nil {
			t.Fatal("expected symlink rejection")
		}
	}

	// Oversized file rejection in readBoundedRegularFile.
	if _, err := readBoundedRegularFile(elfPath, 16); err == nil {
		t.Fatal("expected oversized file rejection")
	}

	// Empty path rejection.
	if _, err := readBoundedRegularFile("   ", 1024); err == nil {
		t.Fatal("expected empty path rejection")
	}
}

func TestTelemetryRegressionTieBreakAndDeltaEdgesW40(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	shaA := strings.Repeat("a", 40)
	shaB := strings.Repeat("b", 40)
	shaC := strings.Repeat("c", 40)

	// Equal CommitTimestamp, tie-break by RecordedAt then CommitSHA.
	p1 := Point{
		Repository:      "bsikar/ra8-firmware",
		Source:          SourceFirmware,
		Target:          "app",
		CommitSHA:       shaA,
		ELFSections:     ELFSections{TextBytes: 10000, FlashBytes: 10000, RAMBytes: 2000},
		TestDurationMS:  1000,
		EmulatorMIPS:    200,
		CommitTimestamp: t0,
		RecordedAt:      t0,
	}
	p2 := Point{
		Repository:      "bsikar/ra8-firmware",
		Source:          SourceFirmware,
		Target:          "app",
		CommitSHA:       shaB,
		ELFSections:     ELFSections{TextBytes: 9500, FlashBytes: 9500, RAMBytes: 1900},
		TestDurationMS:  900,
		EmulatorMIPS:    220,
		CommitTimestamp: t0,
		RecordedAt:      t0,
	}
	p3 := Point{
		Repository:      "bsikar/ra8-firmware",
		Source:          SourceFirmware,
		Target:          "app",
		CommitSHA:       shaC,
		ELFSections:     ELFSections{TextBytes: 9400, FlashBytes: 9400, RAMBytes: 1850},
		TestDurationMS:  850,
		EmulatorMIPS:    230,
		CommitTimestamp: t0,
		RecordedAt:      t0.Add(time.Minute),
	}
	// Improvements produce zero regression alerts.
	if alerts := EvaluateRegressions([]Point{p3, p2, p1}); len(alerts) != 0 {
		t.Fatalf("expected 0 alerts on improving series, got %+v", alerts)
	}

	// BuildDeltaReport with base-only (removed) and head-only (new) targets.
	removedBase := Point{
		Repository:  "bsikar/ra8-firmware",
		Source:      SourceFirmware,
		Target:      "old_demo",
		CommitSHA:   shaA,
		ELFSections: ELFSections{FlashBytes: 5000, RAMBytes: 1000},
	}
	addedHead := Point{
		Repository:  "bsikar/ra8-firmware",
		Source:      SourceFirmware,
		Target:      "new_demo",
		CommitSHA:   shaB,
		ELFSections: ELFSections{FlashBytes: 6000, RAMBytes: 1200},
	}
	rep := BuildDeltaReport("bsikar/ra8-firmware", "dev", "feat/w40", 77, []Point{removedBase, p1}, []Point{addedHead, p3})
	if len(rep.Targets) != 3 {
		t.Fatalf("expected 3 delta targets, got %d", len(rep.Targets))
	}
	md := rep.RenderMarkdown()
	if !strings.Contains(md, "old_demo") || !strings.Contains(md, "new_demo") || !strings.Contains(md, "PR #77") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}
}

func TestTelemetryELFAndDeltaConcurrentW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	elfPath := filepath.Join(tmp, "concurrent.elf")
	if err := os.WriteFile(elfPath, buildMinimalELF32W40(2048, 512, 128, 256), 0o600); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				sec, _, err := InspectELF(elfPath)
				if err != nil || sec.TextBytes != 2048 {
					t.Errorf("worker %d InspectELF failed: sec=%+v err=%v", id, sec, err)
					return
				}
				b := Point{Repository: "bsikar/ra8-firmware", Source: SourceFirmware, Target: "t", CommitSHA: strings.Repeat("a", 40), ELFSections: sec}
				h := Point{Repository: "bsikar/ra8-firmware", Source: SourceFirmware, Target: "t2", CommitSHA: strings.Repeat("b", 40), ELFSections: sec}
				_ = BuildDeltaReport("bsikar/ra8-firmware", "dev", "feat/race", id+1, []Point{b}, []Point{h}).RenderMarkdown()
			}
		}(i)
	}
	wg.Wait()
}

func FuzzTelemetryELFInspectAndDeltaW40(f *testing.F) {
	f.Add(uint16(256), uint16(128), uint16(64), uint16(32), []byte{0x7f, 'E', 'L', 'F'})
	f.Add(uint16(0), uint16(0), uint16(0), uint16(0), []byte("not-an-elf"))

	f.Fuzz(func(t *testing.T, textSz, roSz, dataSz, bssSz uint16, raw []byte) {
		tmp := t.TempDir()
		validPath := filepath.Join(tmp, "valid.elf")
		elfBytes := buildMinimalELF32W40(uint32(textSz%4096), uint32(roSz%2048), uint32(dataSz%1024), uint32(bssSz%1024))
		if err := os.WriteFile(validPath, elfBytes, 0o600); err == nil {
			sec, _, err := InspectELF(validPath)
			if err != nil {
				t.Fatalf("synthesized valid ELF failed InspectELF: %v", err)
			}
			if sec.FlashBytes != sec.TextBytes+sec.RodataBytes+sec.DataBytes {
				t.Fatalf("flash invariant broken: %+v", sec)
			}
		}
		if len(raw) <= 4096 {
			fuzzPath := filepath.Join(tmp, "fuzz.elf")
			if err := os.WriteFile(fuzzPath, raw, 0o600); err == nil {
				_, _, _ = InspectELF(fuzzPath)
			}
		}
	})
}
