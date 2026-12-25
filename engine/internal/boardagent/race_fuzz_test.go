// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func newPrivateStateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	return dir
}

func TestBoardAgentFileHighWaterConcurrencyAndBoundaries(t *testing.T) {
	dir := newPrivateStateDir(t)
	statePath := filepath.Join(dir, "ek-ra8d2.state")

	// Constructor validation.
	if _, err := NewFileHighWater("", "ek-ra8d2"); !errors.Is(err, errUnsafeState) {
		t.Fatalf("empty path err = %v, want errUnsafeState", err)
	}
	if _, err := NewFileHighWater(statePath, "../bad"); !errors.Is(err, errUnsafeState) {
		t.Fatalf("invalid boardID err = %v, want errUnsafeState", err)
	}

	store, err := NewFileHighWater(statePath, "ek-ra8d2")
	if err != nil {
		t.Fatalf("NewFileHighWater: %v", err)
	}
	if got, err := store.Load(); err != nil || got != 0 {
		t.Fatalf("initial Load = (%d,%v), want (0,nil)", got, err)
	}
	if err := store.Advance(0); !errors.Is(err, errGenerationInvalid) {
		t.Fatalf("Advance(0) err = %v, want errGenerationInvalid", err)
	}

	// Nil receiver guards.
	var nilStore *FileHighWater
	if _, err := nilStore.Load(); !errors.Is(err, errUnsafeState) {
		t.Fatalf("nil Load err = %v, want errUnsafeState", err)
	}
	if err := nilStore.Advance(1); !errors.Is(err, errGenerationInvalid) {
		t.Fatalf("nil Advance err = %v, want errGenerationInvalid", err)
	}

	// Concurrent Advance + Load across 8 goroutines under -race.
	var wg sync.WaitGroup
	for g := uint64(1); g <= 8; g++ {
		wg.Add(1)
		gen := g * 10
		go func(target uint64) {
			defer wg.Done()
			err := store.Advance(target)
			if err != nil && !errors.Is(err, errGenerationRollback) {
				t.Errorf("Advance(%d) unexpected err: %v", target, err)
			}
			if _, lErr := store.Load(); lErr != nil {
				t.Errorf("concurrent Load err: %v", lErr)
			}
		}(gen)
	}
	wg.Wait()

	finalGen, err := store.Load()
	if err != nil || finalGen != 80 {
		t.Fatalf("finalGen = %d, err=%v, want 80", finalGen, err)
	}
	// Equal write is idempotent; lower write fails with rollback.
	if err := store.Advance(80); err != nil {
		t.Fatalf("idempotent Advance(80): %v", err)
	}
	if err := store.Advance(79); !errors.Is(err, errGenerationRollback) {
		t.Fatalf("rollback Advance(79) err = %v, want errGenerationRollback", err)
	}

	// Corrupt / wrong-board / duplicate-key / symlink state files rejected.
	badPayloads := []string{
		"schema_version=2\nboard_id=ek-ra8d2\nhigh_water=1\n",
		"schema_version=1\nboard_id=other-board\nhigh_water=1\n",
		"schema_version=1\nboard_id=ek-ra8d2\nhigh_water=01\n",
		"schema_version=1\nboard_id=ek-ra8d2\nhigh_water=1\nhigh_water=2\n",
		"not-a-kv-line\n",
	}
	for i, payload := range badPayloads {
		badPath := filepath.Join(dir, "bad.state")
		if err := os.WriteFile(badPath, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		badStore, err := NewFileHighWater(badPath, "ek-ra8d2")
		if err != nil {
			t.Fatalf("bad case %d NewFileHighWater: %v", i, err)
		}
		if _, err := badStore.Load(); !errors.Is(err, errUnsafeState) {
			t.Fatalf("bad case %d Load err = %v, want errUnsafeState", i, err)
		}
	}
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(dir, "link.state")
		if err := os.Symlink(statePath, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHighWater(linkPath, "ek-ra8d2"); !errors.Is(err, errUnsafeState) {
			t.Fatalf("symlink state err = %v, want errUnsafeState", err)
		}
	}

	// Reserved recovery sum guardrails.
	if err := checkReservedRecoveryIsOperable(10*time.Second, -time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("negative flash restore err = %v, want errInvalidAgent", err)
	}
	if err := checkReservedRecoveryIsOperable(maxBoardOperation, time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("excessive combined recovery err = %v, want errInvalidAgent", err)
	}
	if err := checkReservedRecoveryIsOperable(30*time.Second, 30*time.Second); err != nil {
		t.Fatalf("valid recovery sum err = %v", err)
	}
}

func FuzzBoardAgentHighWaterStateFile(f *testing.F) {
	f.Add([]byte("schema_version=1\nboard_id=ek-ra8d2\nhigh_water=42\n"), int64(30), int64(10))
	f.Add([]byte("garbage"), int64(-5), int64(0))
	f.Add([]byte{}, int64(3600), int64(100))

	f.Fuzz(func(t *testing.T, raw []byte, marginSec, restoreSec int64) {
		if marginSec >= 0 && marginSec <= 7200 && restoreSec >= -60 && restoreSec <= 7200 {
			_ = checkReservedRecoveryIsOperable(time.Duration(marginSec)*time.Second, time.Duration(restoreSec)*time.Second)
		}
		if len(raw) > 1024 {
			return
		}
		dir := newPrivateStateDir(t)
		p := filepath.Join(dir, "fuzz.state")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := NewFileHighWater(p, "ek-ra8d2")
		if err != nil {
			t.Fatalf("NewFileHighWater: %v", err)
		}
		_, _ = st.Load()
	})
}
