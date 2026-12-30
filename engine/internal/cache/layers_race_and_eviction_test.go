// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type flakyDeleteBackend struct {
	ObjectBackend
	failDeletes atomic.Bool
	deletedMu   sync.Mutex
	deleted     []string
}

func (b *flakyDeleteBackend) Delete(ctx context.Context, key string) error {
	if b.failDeletes.Load() {
		return errors.New("simulated cloud storage delete failure")
	}
	err := b.ObjectBackend.Delete(ctx, key)
	if err == nil {
		b.deletedMu.Lock()
		b.deleted = append(b.deleted, key)
		b.deletedMu.Unlock()
	}
	return err
}

func TestLayer1And2PerKeyLockingPreventsRaceAndTornReads(t *testing.T) {
	ctx := context.Background()
	st, err := NewStore(ctx, Config{
		RootDir:        t.TempDir(),
		MaxTotalBytes:  64 << 20,
		MaxObjectBytes: 8 << 20,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	pkgHash := "1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	payloadA := bytes.Repeat([]byte("A"), 4096)
	payloadB := bytes.Repeat([]byte("B"), 4096)

	var wg sync.WaitGroup
	var conflicts atomic.Int32
	var corrupts atomic.Int32
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := range 5 {
				data := payloadA
				if (idx+j)%2 == 1 {
					data = payloadB
				}
				_, putErr := st.PutSharedPkg(ctx, pkgHash, "", bytes.NewReader(data))
				if errors.Is(putErr, errImmutableConflict) {
					conflicts.Add(1)
				} else if putErr != nil {
					t.Errorf("PutSharedPkg unexpected err = %v", putErr)
				}
				rc, _, _, getErr := st.GetSharedPkg(ctx, pkgHash)
				if errors.Is(getErr, errCorruptObject) {
					corrupts.Add(1)
				} else if getErr == nil {
					_, _ = io.Copy(io.Discard, rc)
					_ = rc.Close()
				}
			}
		}(i)
	}
	wg.Wait()
	if corrupts.Load() != 0 {
		t.Fatalf("corrupt reads = %d, want 0 under per-key locking", corrupts.Load())
	}
	if conflicts.Load() == 0 {
		t.Fatal("expected immutable conflict errors when putting mismatched digests to same Layer-1 hash")
	}

	// Layer-2 concurrent PutArtifact + GetArtifact must never trigger false corrupt deletion.
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := range 5 {
				buf := bytes.Repeat([]byte{byte('a' + (idx+j)%20)}, 2048)
				if _, pErr := st.PutArtifact(ctx, "bsikar", "ra8-firmware", "harness", "linux-x64", "", bytes.NewReader(buf)); pErr != nil {
					t.Errorf("PutArtifact err = %v", pErr)
				}
				rc, _, _, gErr := st.GetArtifact(ctx, "bsikar", "ra8-firmware", "harness", "linux-x64")
				if errors.Is(gErr, errCorruptObject) {
					corrupts.Add(1)
				} else if gErr == nil {
					_, _ = io.Copy(io.Discard, rc)
					_ = rc.Close()
				}
			}
		}(i)
	}
	wg.Wait()
	if corrupts.Load() != 0 {
		t.Fatalf("Layer-2 corrupt reads = %d, want 0 under per-key locking", corrupts.Load())
	}
}

func TestExecuteEvictionsRequeuesFailedBackendDeletes(t *testing.T) {
	ctx := context.Background()
	local, err := newLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("newLocalBackend: %v", err)
	}
	flaky := &flakyDeleteBackend{ObjectBackend: local}
	now := time.Now().UTC()
	st, err := newStoreWithBackend(ctx, Config{
		RootDir:        t.TempDir(),
		MaxTotalBytes:  4096,
		MaxObjectBytes: 4096,
		TTL:            time.Minute,
		Now:            func() time.Time { return now },
	}, flaky)
	if err != nil {
		t.Fatalf("newStoreWithBackend: %v", err)
	}

	if _, err := st.PutArtifact(ctx, "bsikar", "ra8-firmware", "tool", "k1", "", bytes.NewReader(bytes.Repeat([]byte("x"), 1024))); err != nil {
		t.Fatalf("PutArtifact: %v", err)
	}

	flaky.failDeletes.Store(true)
	stats, err := st.Prune(ctx, now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("Prune(fail): %v", err)
	}
	if stats.RemovedObjects != 0 {
		t.Fatalf("RemovedObjects during backend delete outage = %d, want 0", stats.RemovedObjects)
	}
	if got := st.pendingDeleteCount(); got == 0 {
		t.Fatal("expected failed eviction keys to be queued in pendingDeleteKeys")
	}

	// Backend recovers -> subsequent Prune drains pendingDeleteKeys cleanly.
	flaky.failDeletes.Store(false)
	if _, err := st.Prune(ctx, now.Add(6*time.Minute)); err != nil {
		t.Fatalf("Prune(recover): %v", err)
	}
	if got := st.pendingDeleteCount(); got != 0 {
		t.Fatalf("pendingDeleteCount after recovery = %d, want 0", got)
	}
}
