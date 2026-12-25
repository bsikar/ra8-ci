// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaleset

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestW37ScalesetIdentifierValidators(t *testing.T) {
	validVM := []string{"a", "ra8-ci-01", "a0-z9", strings.Repeat("a", 63)}
	invalidVM := []string{"", "-bad", "_bad", ".bad", "has space", "bad/slash", strings.Repeat("a", 64)}
	for _, s := range validVM {
		if !ValidVMName(s) {
			t.Errorf("ValidVMName(%q) = false, want true", s)
		}
	}
	for _, s := range invalidVM {
		if ValidVMName(s) {
			t.Errorf("ValidVMName(%q) = true, want false", s)
		}
	}

	validProv := []string{"a", "azure", "proxmox_1", "hyperv-2", strings.Repeat("z", 32)}
	invalidProv := []string{"", "Azure", "1azure", "-azure", "bad.dot", strings.Repeat("z", 33)}
	for _, s := range validProv {
		if !ValidProviderName(s) {
			t.Errorf("ValidProviderName(%q) = false, want true", s)
		}
	}
	for _, s := range invalidProv {
		if ValidProviderName(s) {
			t.Errorf("ValidProviderName(%q) = true, want false", s)
		}
	}

	validID := []string{"0", "vm/101:slot-1_a.b", strings.Repeat("x", 128)}
	invalidID := []string{"", "/leading", "-leading", "space in id", strings.Repeat("x", 129)}
	for _, s := range validID {
		if !ValidInstanceID(s) {
			t.Errorf("ValidInstanceID(%q) = false, want true", s)
		}
		if !ValidResourcePart(s) {
			t.Errorf("ValidResourcePart(%q) = false, want true", s)
		}
	}
	for _, s := range invalidID {
		if ValidInstanceID(s) {
			t.Errorf("ValidInstanceID(%q) = true, want false", s)
		}
		if ValidResourcePart(s) {
			t.Errorf("ValidResourcePart(%q) = true, want false", s)
		}
	}

	validUser := []string{"a", "_svc", "runner_user.1-a", strings.Repeat("u", 32)}
	invalidUser := []string{"", "1user", "-user", ".user", "user/name", strings.Repeat("u", 33)}
	for _, s := range validUser {
		if !ValidUserName(s) {
			t.Errorf("ValidUserName(%q) = false, want true", s)
		}
	}
	for _, s := range invalidUser {
		if ValidUserName(s) {
			t.Errorf("ValidUserName(%q) = true, want false", s)
		}
	}
}

func TestW37ScalesetUnknownOutcomeErrorAndUnwrap(t *testing.T) {
	var nilErr *UnknownOutcomeError
	if got := nilErr.Error(); got != "" {
		t.Fatalf("nil UnknownOutcomeError.Error() = %q, want empty", got)
	}
	if got := nilErr.Unwrap(); got != nil {
		t.Fatalf("nil UnknownOutcomeError.Unwrap() = %v, want nil", got)
	}

	noCause := &UnknownOutcomeError{
		OperationID:    "op-1",
		ProviderTaskID: "task-1",
	}
	if !errors.Is(noCause, ErrUnknownOutcome) {
		t.Fatal("expected errors.Is(noCause, ErrUnknownOutcome) == true")
	}
	if unwrapped := noCause.Unwrap(); len(unwrapped) != 1 || unwrapped[0] != ErrUnknownOutcome {
		t.Fatalf("noCause.Unwrap() = %v, want [ErrUnknownOutcome]", unwrapped)
	}
	if msg := noCause.Error(); !strings.Contains(msg, "op-1") || !strings.Contains(msg, "task-1") {
		t.Fatalf("noCause.Error() = %q, missing op/task ids", msg)
	}

	cause := errors.New("upstream timeout")
	withCause := &UnknownOutcomeError{
		OperationID:    "op-2",
		ProviderTaskID: "task-2",
		Cause:          cause,
	}
	if !errors.Is(withCause, ErrUnknownOutcome) || !errors.Is(withCause, cause) {
		t.Fatalf("withCause must unwrap to both ErrUnknownOutcome and cause: %v", withCause.Unwrap())
	}
	if msg := withCause.Error(); !strings.Contains(msg, "upstream timeout") || !strings.Contains(msg, "op-2") {
		t.Fatalf("withCause.Error() = %q, missing cause/op", msg)
	}
}

func TestW37ScalesetValidatorsConcurrentRace(t *testing.T) {
	inputs := []string{"ra8-vm-1", "azure", "vm/42:slot", "runner_1", "linux", "windows", "invalid space"}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				for _, in := range inputs {
					_ = ValidVMName(in)
					_ = ValidProviderName(in)
					_ = ValidInstanceID(in)
					_ = ValidResourcePart(in)
					_ = ValidUserName(in)
					_ = ValidGuestOS(in)
					_ = GuestOSAllowed(in, []string{"linux", "windows"})
				}
				_, _ = NormalizeAllowedGuestOS([]string{" Linux ", "WINDOWS"})
				err := &UnknownOutcomeError{OperationID: "op", ProviderTaskID: "t", Cause: ErrConflict}
				_ = err.Error()
				_ = errors.Is(err, ErrUnknownOutcome)
			}
		}()
	}
	wg.Wait()
}

func FuzzScalesetValidatorsAndGuestOSW37(f *testing.F) {
	f.Add("ra8-vm-01", "linux", "windows")
	f.Add("", "  LINUX ", "darwin")
	f.Add("vm/1:2_3.4-5", "windows", "windows")
	f.Fuzz(func(t *testing.T, s, osA, osB string) {
		if ValidVMName(s) && (len(s) == 0 || len(s) > 63) {
			t.Fatalf("ValidVMName accepted out-of-range length %d", len(s))
		}
		if ValidProviderName(s) && (len(s) == 0 || len(s) > 32) {
			t.Fatalf("ValidProviderName accepted out-of-range length %d", len(s))
		}
		if ValidInstanceID(s) != ValidResourcePart(s) {
			t.Fatalf("ValidInstanceID(%q) != ValidResourcePart(%q)", s, s)
		}
		if ValidUserName(s) && (len(s) == 0 || len(s) > 32) {
			t.Fatalf("ValidUserName accepted out-of-range length %d", len(s))
		}
		norm, err := NormalizeAllowedGuestOS([]string{osA, osB})
		if err == nil {
			for _, item := range norm {
				if !ValidGuestOS(item) || !GuestOSAllowed(item, norm) {
					t.Fatalf("normalized guest OS %q failed validity/allowlist check", item)
				}
			}
			// Re-normalizing valid output must be idempotent.
			norm2, err2 := NormalizeAllowedGuestOS(norm)
			if err2 != nil || len(norm2) != len(norm) {
				t.Fatalf("NormalizeAllowedGuestOS not idempotent: %v -> %v, err=%v", norm, norm2, err2)
			}
		}
	})
}
