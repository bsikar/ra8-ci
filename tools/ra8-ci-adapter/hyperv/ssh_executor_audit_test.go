// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestMakeIdempotentProcessCloserHandlesConcurrentDoubleClose(t *testing.T) {
	exitCh := make(chan error, 1)
	var kills atomic.Int32
	closer := makeIdempotentProcessCloser(func() error {
		kills.Add(1)
		exitCh <- nil
		return nil
	}, exitCh)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			closer()
		}()
	}
	wg.Wait()
	closer()
	if kills.Load() != 1 {
		t.Fatalf("expected kill to execute exactly once, got %d", kills.Load())
	}
}

func TestSSHExecutorGuardsNilContext(t *testing.T) {
	if _, _, err := openGuestSSHTunnel(nil, HostConfig{Name: "h1"}, "192.0.2.10", 22); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil context in openGuestSSHTunnel, got %v", err)
	}
	exec := &SSHPowerShellExecutor{}
	if _, err := exec.runPS(nil, HostConfig{Name: "h1", Transport: string(TransportSSH)}, "exit 0"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil context in runPS, got %v", err)
	}
}
