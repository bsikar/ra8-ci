// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/store"
	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

func TestSignedBackupGateAtMaxBackupAttestationBytesAndOnePast(t *testing.T) {
	gate, attestation, key := backupGateFixture(t)
	signed, err := SignBackupAttestation(attestation, key)
	if err != nil {
		t.Fatal(err)
	}

	writePadded := func(size int) {
		pad := size - len(signed)
		if pad < 0 {
			t.Fatalf("size %d smaller than %d-byte attestation", size, len(signed))
		}
		raw := append(append([]byte{}, signed...), bytes.Repeat([]byte("\n"), pad)...)
		if err := os.WriteFile(gate.path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := testprivatefile.OwnerOnly(gate.path); err != nil {
			t.Fatal(err)
		}
	}

	writePadded(maxBackupAttestationBytes)
	if err := gate.Check(context.Background(), gate.approvalID); err != nil {
		t.Fatalf("attestation at %d bytes refused: %v", maxBackupAttestationBytes, err)
	}

	writePadded(maxBackupAttestationBytes + 1)
	err = gate.Check(context.Background(), gate.approvalID)
	if err == nil || err.Error() != "backup attestation must be a bounded, non-writable regular file" {
		t.Fatalf("attestation at %d bytes got %v, want bounded-file refusal", maxBackupAttestationBytes+1, err)
	}
}

type perIDRevoker struct {
	failIDs map[string]error
}

func (r *perIDRevoker) RevokeRegistration(_ context.Context, vm store.RunnerVM) error {
	return r.failIDs[vm.ID]
}
func (r *perIDRevoker) DestroyGuest(context.Context, store.RunnerVM) error   { return nil }
func (r *perIDRevoker) ReleaseLease(context.Context, store.RunnerVM) error   { return nil }
func (r *perIDRevoker) AbandonAttempt(context.Context, store.RunnerVM) error { return nil }

func TestUnclaimedReaperFailuresAtMaxMinusOneAndMax(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	build := func(failures int) (*fakeUnclaimedQueue, *perIDRevoker) {
		rows := make([]store.RunnerVM, 0, failures+1)
		failIDs := map[string]error{}
		for i := 0; i < failures; i++ {
			id := fmt.Sprintf("fail-%d", i)
			rows = append(rows, expiredVM(id, now.Add(-time.Hour)))
			failIDs[id] = errors.New("forge down")
		}
		rows = append(rows, expiredVM("healthy", now.Add(-time.Hour)))
		return &fakeUnclaimedQueue{rows: rows}, &perIDRevoker{failIDs: failIDs}
	}

	underQ, underR := build(maxUnclaimedFailures - 1)
	report, err := reaperAt(t, now, underQ, underR).Reap(context.Background())
	if !errors.Is(err, ErrUnclaimedIncomplete) || strings.Contains(err.Error(), "abandoned") {
		t.Fatalf("at %d failures got %v, want non-abandoned partial error", maxUnclaimedFailures-1, err)
	}
	if report.Partial != maxUnclaimedFailures-1 || report.Reaped != 1 || report.Scanned != maxUnclaimedFailures {
		t.Fatalf("under-ceiling report = %+v", report)
	}

	atQ, atR := build(maxUnclaimedFailures)
	if len(atQ.rows) != maxUnclaimedFailures+1 {
		t.Fatalf("rows = %d, want %d", len(atQ.rows), maxUnclaimedFailures+1)
	}
	report, err = reaperAt(t, now, atQ, atR).Reap(context.Background())
	wantSub := fmt.Sprintf("abandoned the pass after %d failures", maxUnclaimedFailures)
	if !errors.Is(err, ErrUnclaimedIncomplete) || !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("at %d failures got %v, want %q", maxUnclaimedFailures, err, wantSub)
	}
	if report.Scanned != maxUnclaimedFailures || report.Partial != maxUnclaimedFailures || report.Reaped != 0 {
		t.Fatalf("at-ceiling report = %+v, want healthy item %d untouched", report, maxUnclaimedFailures+1)
	}
}
