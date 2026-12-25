// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestRunUsageAndConcurrentDriverDispatch(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d, want 2", code)
	}
	if code := run([]string{"unknown-task-w4"}); code != 2 {
		t.Fatalf("run(unknown) = %d, want 2", code)
	}
	drivers := []string{"azure", "gcp", "hyperv", "proxmox"}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := drivers[idx%len(drivers)]
			d, ok := labsupply.Lookup(name)
			if !ok || d == nil {
				t.Errorf("driver %q not registered", name)
				return
			}
			if _, err := d.ResolveConfig(json.RawMessage(`{}`)); err == nil {
				t.Errorf("driver %q unexpectedly accepted empty config", name)
			}
			if code := run([]string{"unknown-race-cmd"}); code != 2 {
				t.Errorf("concurrent run() = %d, want 2", code)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzAdapterMainDrivers(f *testing.F) {
	f.Add("azure", `{}`)
	f.Add("gcp", `not-json`)
	f.Add("hyperv", `{"hosts":[]}`)
	f.Add("proxmox", `{"node":"pve1"}`)
	f.Add("unknown-driver", `{}`)

	f.Fuzz(func(t *testing.T, driverName, rawCfg string) {
		d, ok := labsupply.Lookup(driverName)
		if !ok || d == nil {
			return
		}
		_, _ = d.ResolveConfig(json.RawMessage(rawCfg))
	})
}
