// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"sync"
	"testing"
)

func TestSetMaxActiveRunnerVMsConcurrentRace(t *testing.T) {
	var nilStore *Store
	if err := nilStore.SetMaxActiveRunnerVMs(5); err == nil {
		t.Fatal("nil Store.SetMaxActiveRunnerVMs should fail")
	}
	if got := nilStore.maxActiveRunnerVMsLimit(); got != 0 {
		t.Fatalf("nil Store.maxActiveRunnerVMsLimit() = %d, want 0", got)
	}

	st := &Store{}
	if err := st.SetMaxActiveRunnerVMs(-1); err == nil {
		t.Fatal("negative limit should fail")
	}
	if err := st.SetMaxActiveRunnerVMs(10001); err == nil {
		t.Fatal("limit above 10000 should fail")
	}

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(base int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if err := st.SetMaxActiveRunnerVMs((base*50 + i) % 1000); err != nil {
					t.Errorf("SetMaxActiveRunnerVMs: %v", err)
					return
				}
			}
		}(w)
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				v := st.maxActiveRunnerVMsLimit()
				if v < 0 || v > 10000 {
					t.Errorf("out-of-range limit %d", v)
					return
				}
			}
		}()
	}
	wg.Wait()
}
