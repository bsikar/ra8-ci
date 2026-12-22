// SPDX-License-Identifier: MIT

package envnames

import "testing"

func TestLookupReadsRA8CIPrefix(t *testing.T) {
	t.Setenv("RA8_CI_TEST_SETTING", "canonical")
	value, set := lookup("TEST_SETTING")
	if !set || value != "canonical" {
		t.Fatalf("Lookup() = %q, %v, want canonical", value, set)
	}
}

func TestLookupUnset(t *testing.T) {
	if _, set := lookup("TEST_SETTING"); set {
		t.Fatal("Lookup() reported an unset setting as set")
	}
}

func TestLookupEmptySet(t *testing.T) {
	t.Setenv("RA8_CI_TEST_SETTING", "")
	value, set := lookup("TEST_SETTING")
	if !set || value != "" {
		t.Fatalf("Lookup() = %q, %v, want empty set", value, set)
	}
}
