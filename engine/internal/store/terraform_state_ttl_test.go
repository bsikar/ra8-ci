// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTerraformStateLockTTLAndStaleDetection(t *testing.T) {
	st := &Store{}
	if got := st.terraformStateLockTTL(); got != DefaultTerraformStateLockTTL {
		t.Fatalf("default TTL = %v, want %v", got, DefaultTerraformStateLockTTL)
	}
	if err := st.SetTerraformStateLockTTL(-time.Second); !errors.Is(err, ErrInvalid) {
		t.Fatalf("negative TTL err = %v, want ErrInvalid", err)
	}
	if err := st.SetTerraformStateLockTTL(10 * time.Minute); err != nil {
		t.Fatalf("SetTerraformStateLockTTL: %v", err)
	}
	if got := st.terraformStateLockTTL(); got != 10*time.Minute {
		t.Fatalf("custom TTL = %v, want 10m", got)
	}

	now := time.Now().UTC()
	freshLock := sql.NullTime{Time: now.Add(-5 * time.Minute), Valid: true}
	staleLock := sql.NullTime{Time: now.Add(-15 * time.Minute), Valid: true}
	if st.isTerraformLockStale(freshLock, now) {
		t.Fatal("fresh lock reported stale")
	}
	if !st.isTerraformLockStale(staleLock, now) {
		t.Fatal("stale lock not reported stale")
	}
	if st.isTerraformLockStale(sql.NullTime{}, now) {
		t.Fatal("null locked_at should not report stale")
	}

	// Validation checks on ForceUnlockRunnerVMTerraformState.
	if _, err := st.ForceUnlockRunnerVMTerraformState(context.Background(), "", "0195a3f1-7b4d-7000-8000-000000000001", "stuck"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ForceUnlock empty actor err = %v, want ErrInvalid", err)
	}
	if _, err := st.ForceUnlockRunnerVMTerraformState(context.Background(), "op", "0195a3f1-7b4d-7000-8000-000000000001", "   "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ForceUnlock empty reason err = %v, want ErrInvalid", err)
	}

	// Verify unclaimedCandidate excludes unknown_outcome = true.
	if !strings.Contains(unclaimedCandidate, "unknown_outcome = false") {
		t.Fatalf("unclaimedCandidate = %q, must exclude unknown_outcome = true", unclaimedCandidate)
	}
	// Verify ListExpiredUnclaimedRunnerVMsForProvider rejects invalid provider.
	if _, err := st.ListExpiredUnclaimedRunnerVMsForProvider(context.Background(), "bsikar/ra8-ci", "", 1, now, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ListExpiredUnclaimedRunnerVMsForProvider empty provider = %v, want ErrInvalid", err)
	}
}
