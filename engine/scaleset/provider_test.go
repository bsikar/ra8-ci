// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaleset

import (
	"errors"
	"testing"
)

func TestNormalizeAllowedGuestOS(t *testing.T) {
	got, err := NormalizeAllowedGuestOS(nil)
	if err != nil || got != nil {
		t.Fatalf("NormalizeAllowedGuestOS(nil) = (%v, %v), want (nil, nil)", got, err)
	}

	if _, err := NormalizeAllowedGuestOS([]string{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NormalizeAllowedGuestOS([]) error = %v, want ErrInvalid", err)
	}

	got, err = NormalizeAllowedGuestOS([]string{" Linux ", "WINDOWS"})
	if err != nil {
		t.Fatalf("NormalizeAllowedGuestOS valid failed: %v", err)
	}
	if len(got) != 2 || got[0] != "linux" || got[1] != "windows" {
		t.Fatalf("NormalizeAllowedGuestOS = %v, want [linux windows]", got)
	}

	if _, err := NormalizeAllowedGuestOS([]string{"linux", "Linux"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate allowed_guest_os error = %v, want ErrInvalid", err)
	}

	if _, err := NormalizeAllowedGuestOS([]string{"macos"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid allowed_guest_os error = %v, want ErrInvalid", err)
	}
}

func TestGuestOSAllowed(t *testing.T) {
	if !GuestOSAllowed("windows", nil) {
		t.Fatal("empty allowlist should permit windows")
	}
	if !GuestOSAllowed("Linux", []string{"linux"}) {
		t.Fatal("matching case-insensitive linux should be permitted")
	}
	if GuestOSAllowed("windows", []string{"linux"}) {
		t.Fatal("windows should be rejected when allowlist is [linux]")
	}
}

func TestUnknownOutcomeErrorUnwrapsSentinelAndCause(t *testing.T) {
	cause := errors.New("typed terraform cause")
	err := &UnknownOutcomeError{
		OperationID: "op-1",
		Cause:       cause,
	}
	if !errors.Is(err, ErrUnknownOutcome) {
		t.Fatal("errors.Is(UnknownOutcomeError, ErrUnknownOutcome) = false, want true")
	}
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is(UnknownOutcomeError, cause) = false, want true")
	}
}
