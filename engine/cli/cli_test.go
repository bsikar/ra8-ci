// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"sync"
	"testing"
)

func TestMainUsageAndUnknownCommand(t *testing.T) {
	if code := Main(nil); code != 2 {
		t.Fatalf("Main(nil) = %d, want 2", code)
	}
	if code := Main([]string{"nonexistent-subcommand-xyz"}); code != 2 {
		t.Fatalf("Main(unknown) = %d, want 2", code)
	}
}

func TestMainConcurrentCallsRaceSafe(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var args []string
			if idx%2 == 1 {
				args = []string{"invalid-cmd-race"}
			}
			if code := Main(args); code != 2 {
				t.Errorf("concurrent Main(%v) = %d, want 2", args, code)
			}
		}(i)
	}
	wg.Wait()
}
