// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"testing"
)

func TestSetMaxActiveRunnerVMsValidation(t *testing.T) {
	var nilStore *Store
	if err := nilStore.SetMaxActiveRunnerVMs(1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil Store.SetMaxActiveRunnerVMs(1) = %v, want ErrInvalid", err)
	}

	s := &Store{}
	for _, bad := range []int{-1, -100, 10001} {
		if err := s.SetMaxActiveRunnerVMs(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("SetMaxActiveRunnerVMs(%d) = %v, want ErrInvalid", bad, err)
		}
	}
	for _, good := range []int{0, 1, 500, 10000} {
		if err := s.SetMaxActiveRunnerVMs(good); err != nil {
			t.Fatalf("SetMaxActiveRunnerVMs(%d) unexpected error: %v", good, err)
		}
		if got := s.maxActiveRunnerVMsLimit(); got != good {
			t.Fatalf("maxActiveRunnerVMs = %d, want %d", got, good)
		}
	}
}

func TestCountActiveRunnerVMsValidation(t *testing.T) {
	ctx := context.Background()
	s := &Store{}
	if _, err := s.CountActiveRunnerVMs(ctx, "proxmox", "node1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CountActiveRunnerVMs with nil pool = %v, want ErrInvalid", err)
	}
	if _, err := s.CountActiveRunnerVMsForInstances(ctx, "proxmox", "node1", []string{"9021"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CountActiveRunnerVMsForInstances with nil pool = %v, want ErrInvalid", err)
	}
	if _, err := s.CountActiveRunnerVMsForInstances(ctx, "proxmox", "node1", []string{"bad id!"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CountActiveRunnerVMsForInstances with invalid instance ID = %v, want ErrInvalid", err)
	}
	if _, err := s.CountActiveRunnerVMsForScaleSet(ctx, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CountActiveRunnerVMsForScaleSet with nil pool = %v, want ErrInvalid", err)
	}
	if _, err := s.CountActiveRunnerVMsForRepoScaleSetProvider(ctx, "owner/repo", 1, "azure"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CountActiveRunnerVMsForRepoScaleSetProvider with nil pool = %v, want ErrInvalid", err)
	}
}

func TestReservationRunID(t *testing.T) {
	pattern := regexp.MustCompile(`^[0-9a-f]{16}$`)
	idA := "0195a3f1-7b4d-7000-8000-000000000001"
	idB := "0195a3f1-7b4d-7000-8000-000000000002"

	runA1 := ReservationRunID(idA)
	runA2 := ReservationRunID(idA)
	runB := ReservationRunID(idB)

	if !pattern.MatchString(runA1) {
		t.Fatalf("ReservationRunID(%q) = %q, want 16 lowercase hex chars", idA, runA1)
	}
	if runA1 != runA2 {
		t.Fatalf("ReservationRunID not deterministic: %q != %q", runA1, runA2)
	}
	if runA1 == runB {
		t.Fatalf("distinct reservation IDs produced same RunID %q", runA1)
	}
	sum := sha256.Sum256([]byte("runner-vm-run:" + idA))
	want := hex.EncodeToString(sum[:8])
	if runA1 != want {
		t.Fatalf("ReservationRunID(%q) = %q, want %q", idA, runA1, want)
	}
}
