// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package envnames

import (
	"sync"
	"testing"
)

func TestEnvnamesAllHelpersAndConcurrency(t *testing.T) {
	const suffix = "TEST_RACE_FUZZ_KEY"
	const prefixed = "RA8_CI_" + suffix
	const rawKey = "RA8_RAW_TEST_RACE_FUZZ_KEY"

	// Unset state.
	t.Setenv(prefixed, "")
	if !defined(suffix) || Get(suffix) != "" {
		t.Fatalf("empty-but-set env var must report defined=true and Get=\"\"")
	}

	t.Setenv(prefixed, "catalog.json")
	if v, ok := lookup(suffix); !ok || v != "catalog.json" {
		t.Fatalf("lookup = (%q, %v), want (catalog.json, true)", v, ok)
	}
	if got := Get(suffix); got != "catalog.json" {
		t.Fatalf("Get = %q, want catalog.json", got)
	}
	if !defined(suffix) {
		t.Fatalf("defined(%q) = false, want true", suffix)
	}
	if defined("DEFINITELY_UNSET_RA8_KEY_99999") || Get("DEFINITELY_UNSET_RA8_KEY_99999") != "" {
		t.Fatalf("unset prefixed key must report defined=false and empty Get")
	}

	t.Setenv(rawKey, "direct-val")
	if v, ok := LookupVariable(rawKey); !ok || v != "direct-val" {
		t.Fatalf("LookupVariable = (%q, %v), want (direct-val, true)", v, ok)
	}
	if got := GetVariable(rawKey); got != "direct-val" {
		t.Fatalf("GetVariable = %q, want direct-val", got)
	}
	if v, ok := LookupVariable("DEFINITELY_UNSET_RAW_KEY_99999"); ok || v != "" {
		t.Fatalf("unset raw key must return (\"\", false)")
	}
	if got := GetVariable("DEFINITELY_UNSET_RAW_KEY_99999"); got != "" {
		t.Fatalf("unset GetVariable = %q, want empty", got)
	}

	// Concurrent reads under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if Get(suffix) != "catalog.json" || !defined(suffix) || GetVariable(rawKey) != "direct-val" {
				t.Errorf("concurrent env read mismatch")
			}
		}()
	}
	wg.Wait()
}

func FuzzLookupAndGetVariable(f *testing.F) {
	f.Add("CATALOG_FILE")
	f.Add("")
	f.Add("BAD=NAME")
	f.Fuzz(func(_ *testing.T, name string) {
		_ = Get(name)
		_ = defined(name)
		_ = GetVariable(name)
	})
}
