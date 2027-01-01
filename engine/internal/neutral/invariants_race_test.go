// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package neutral

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestNeutralInvariantsSignalFileAndConcurrency(t *testing.T) {
	// descriptorCouldBeProtectedDevice.
	if !descriptorCouldBeProtectedDevice("/dev", "/dev/ttyUSB0 (deleted)", true) {
		t.Fatalf("deleted ttyUSB0 under /dev must be flagged")
	}
	if !descriptorCouldBeProtectedDevice("/dev", "/dev/bus/usb/001/002", true) {
		t.Fatalf("usb device under /dev must be flagged")
	}
	if descriptorCouldBeProtectedDevice("/dev", "/dev/shm/sem.foo (deleted)", true) {
		t.Fatalf("/dev/shm tmpfs object must NOT be flagged")
	}
	if descriptorCouldBeProtectedDevice("/dev", "socket:[12345]", true) || descriptorCouldBeProtectedDevice("/dev", "/dev/ttyUSB0", false) {
		t.Fatalf("non-path or non-protecting descriptor must NOT be flagged")
	}

	// truncatedProtectedNames & commNamesAProtectedProcess.
	names := []string{"ra8_probe", "JLinkExe", "ra8-hil-privileged", "ra8-hil-privileged.py"}
	protected := map[string]bool{
		"ra8_probe":             true,
		"jlinkexe":              true,
		"ra8-hil-privileged":    true,
		"ra8-hil-privileged.py": true,
	}
	truncated := truncatedProtectedNames(names)
	if !truncated["ra8-hil-privile"] {
		t.Fatalf("expected 15-byte truncated prefix, got %v", truncated)
	}
	if !commNamesAProtectedProcess("ra8-hil-privile", protected, truncated) {
		t.Fatalf("15-byte truncated comm must match protected tool")
	}
	if !commNamesAProtectedProcess("ra8_probe\n", protected, truncated) {
		t.Fatalf("exact protected ra8_probe comm must match")
	}
	if !commNamesAProtectedProcess("JLinkExe\n", protected, truncated) {
		t.Fatalf("exact protected comm must match")
	}
	if commNamesAProtectedProcess("ra8-hil", protected, truncated) || commNamesAProtectedProcess("", protected, truncated) {
		t.Fatalf("short prefix or empty comm must not match")
	}

	// withinRoot strict descendant checks.
	root := t.TempDir()
	child := filepath.Join(root, "sub", "file")
	outside := filepath.Join(filepath.Dir(root), "sibling")
	if !withinRoot(root, child) || withinRoot(root, root) || withinRoot(root, outside) {
		t.Fatalf("withinRoot boundary mismatch")
	}

	// confirmSignalFile verifies inode identity against pre-open stat.
	f1Path := filepath.Join(root, "sig1")
	f2Path := filepath.Join(root, "sig2")
	if err := os.WriteFile(f1Path, []byte("1\n"), 0o644); err != nil {
		t.Fatalf("write sig1: %v", err)
	}
	if err := os.WriteFile(f2Path, []byte("0\n"), 0o644); err != nil {
		t.Fatalf("write sig2: %v", err)
	}
	info1, err := os.Stat(f1Path)
	if err != nil {
		t.Fatalf("stat sig1: %v", err)
	}
	fh1, err := os.Open(f1Path)
	if err != nil {
		t.Fatalf("open sig1: %v", err)
	}
	defer fh1.Close()
	fh2, err := os.Open(f2Path)
	if err != nil {
		t.Fatalf("open sig2: %v", err)
	}
	defer fh2.Close()

	if err := confirmSignalFile(info1, fh1); err != nil {
		t.Fatalf("same file must pass confirmSignalFile: %v", err)
	}
	if err := confirmSignalFile(info1, fh2); err == nil {
		t.Fatalf("swapped file must fail confirmSignalFile")
	}
	if err := confirmSignalFile(nil, fh1); err == nil {
		t.Fatalf("nil stat must fail confirmSignalFile")
	}
	if err := confirmSignalFile(info1, nil); err == nil {
		t.Fatalf("nil handle must fail confirmSignalFile")
	}

	// observationUnderOneStamp.
	now := time.Now().UTC()
	if got, err := observationUnderOneStamp(now, now.Add(time.Second)); err != nil || !got.Equal(now) {
		t.Fatalf("valid observation stamp failed: got=%v err=%v", got, err)
	}
	if _, err := observationUnderOneStamp(time.Time{}, now); err == nil {
		t.Fatalf("zero start stamp must fail")
	}
	if _, err := observationUnderOneStamp(now, now.Add(-time.Second)); err == nil {
		t.Fatalf("inverted stamps must fail")
	}
	if _, err := observationUnderOneStamp(now, now.Add(maxObservationAge+time.Second)); err == nil {
		t.Fatalf("over-long observation span must fail")
	}

	// Concurrent checks under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !commNamesAProtectedProcess("ra8-hil-privile", protected, truncated) {
				t.Errorf("concurrent comm check failed")
			}
			if !descriptorCouldBeProtectedDevice("/dev", "/dev/ttyACM0 (deleted)", true) {
				t.Errorf("concurrent descriptor check failed")
			}
		}()
	}
	wg.Wait()
}

func FuzzProtectedDeviceAndComm(f *testing.F) {
	f.Add("/dev", "/dev/ttyUSB0 (deleted)", "ra8-hil-privile")
	f.Add("/dev", "/dev/shm/x", "bash")
	f.Add("", "", "")
	protected := map[string]bool{"jlinkexe": true, "ra8-hil-privileged": true}
	truncated := truncatedProtectedNames([]string{"ra8-hil-privileged"})
	f.Fuzz(func(_ *testing.T, devRoot, target, comm string) {
		_ = descriptorCouldBeProtectedDevice(devRoot, target, true)
		_ = commNamesAProtectedProcess(comm, protected, truncated)
	})
}
