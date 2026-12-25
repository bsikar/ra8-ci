// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

//go:build linux

package neutral

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxDeviceIdentityAndNumericPID(t *testing.T) {
	if !numericPID("12345") || numericPID("") || numericPID("12a") || numericPID("-1") {
		t.Fatalf("numericPID mismatch")
	}

	// Regular file has no device number; /dev/null has a real kernel Rdev.
	regFile := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(regFile, []byte("hi"), 0o644); err != nil {
		t.Fatalf("write plain: %v", err)
	}
	regInfo, err := os.Stat(regFile)
	if err != nil {
		t.Fatalf("stat plain: %v", err)
	}
	if _, ok := deviceNumber(regInfo); ok {
		t.Fatalf("regular file must not return deviceNumber")
	}
	if _, ok := deviceNumber(nil); ok {
		t.Fatalf("nil info must not return deviceNumber")
	}

	devNullInfo, err := os.Stat("/dev/null")
	if err != nil {
		t.Skip("/dev/null unavailable")
	}
	rdev, ok := deviceNumber(devNullInfo)
	if !ok {
		t.Fatalf("/dev/null must report a deviceNumber")
	}
	fixtures := map[uint64]bool{rdev: true}

	// checkHeldDescriptorIsNotTheFixture catches matching Rdev, ignores non-matching, fails closed on missing.
	if err := checkHeldDescriptorIsNotTheFixture("/dev", "/dev/null", fixtures); err != errHardwareBusy {
		t.Fatalf("matching /dev/null expected errHardwareBusy, got %v", err)
	}
	if err := checkHeldDescriptorIsNotTheFixture("/dev", "/dev/null", map[uint64]bool{rdev + 1: true}); err != nil {
		t.Fatalf("non-matching Rdev expected nil, got %v", err)
	}
	if err := checkHeldDescriptorIsNotTheFixture("/dev", "/dev/definitely-no-such-node-ra8", fixtures); err != errObservationAbsent {
		t.Fatalf("missing node under /dev expected errObservationAbsent, got %v", err)
	}
	if err := checkHeldDescriptorIsNotTheFixture("/dev", regFile, fixtures); err != nil {
		t.Fatalf("path outside /dev expected nil, got %v", err)
	}

	// inspectUnresolvedDescriptor: regular file clears, matching device is busy, missing fd fails closed.
	if cleared, busy := inspectUnresolvedDescriptor(regFile, "/dev", "/dev/shm/foo", fixtures); !cleared || busy {
		t.Fatalf("regular file expected cleared=true busy=false, got %v %v", cleared, busy)
	}
	if cleared, busy := inspectUnresolvedDescriptor("/dev/null", "/dev", "/dev/null (deleted)", fixtures); cleared || !busy {
		t.Fatalf("matching device expected cleared=false busy=true, got %v %v", cleared, busy)
	}
	if cleared, busy := inspectUnresolvedDescriptor(filepath.Join(t.TempDir(), "missing"), "/dev", "/dev/ttyUSB0", fixtures); cleared || busy {
		t.Fatalf("missing fd expected cleared=false busy=false, got %v %v", cleared, busy)
	}
}
