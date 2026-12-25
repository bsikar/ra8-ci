//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package neutral

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNeutralSerialGateMutualExclusionAndCancel(t *testing.T) {
	gate := NewSerialGate()
	var inCritical atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := gate.Lock(context.Background())
			if err != nil {
				t.Errorf("Acquire: %v", err)
				return
			}
			if inCritical.Add(1) != 1 {
				t.Errorf("SerialGate violated mutual exclusion")
			}
			time.Sleep(2 * time.Millisecond)
			inCritical.Add(-1)
			release()
		}()
	}
	wg.Wait()

	release, err := gate.Lock(context.Background())
	if err != nil {
		t.Fatalf("Acquire hold: %v", err)
	}
	defer release()
	cancelCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := gate.Lock(cancelCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended Acquire cancel err = %v, want DeadlineExceeded", err)
	}
}
