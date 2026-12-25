// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package runnerclock

import (
	"net/http"
	"sync"
	"testing"
	"time"
)

// TestNewActionsAPIAtDoesNotMutateSharedHTTPClient verifies concurrent callers
// sharing one *http.Client do not race or mutate the caller's CheckRedirect.
func TestNewActionsAPIAtDoesNotMutateSharedHTTPClient(t *testing.T) {
	shared := &http.Client{Timeout: 5 * time.Second}
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			api, err := newActionsAPIAt("https://api.github.com", "ghp_testtoken123456", shared)
			if err != nil {
				errCh <- err
				return
			}
			if api.client == shared {
				errCh <- http.ErrHandlerTimeout
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("newActionsAPIAt shared client error: %v", err)
	}
	if shared.CheckRedirect != nil {
		t.Fatal("shared *http.Client CheckRedirect was mutated in place")
	}
}
