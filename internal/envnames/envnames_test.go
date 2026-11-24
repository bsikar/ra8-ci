// SPDX-License-Identifier: MIT

package envnames

import "testing"

func TestLookupPrefersBENCHCI(t *testing.T) {
	t.Setenv("RA8CI_TEST_SETTING", "alias")
	t.Setenv("BENCHCI_TEST_SETTING", "primary")
	value, set := Lookup("TEST_SETTING")
	if !set || value != "primary" {
		t.Fatalf("Lookup() = %q, %v, want primary", value, set)
	}
}

func TestLookupFallsBackToRA8CI(t *testing.T) {
	t.Setenv("RA8CI_TEST_SETTING", "alias")
	value, set := Lookup("TEST_SETTING")
	if !set || value != "alias" {
		t.Fatalf("Lookup() = %q, %v, want alias", value, set)
	}
}

func TestLookupUnset(t *testing.T) {
	if _, set := Lookup("TEST_SETTING"); set {
		t.Fatal("Lookup() reported an unset setting as set")
	}
}

func TestLookupEmptyPrimaryFallsBack(t *testing.T) {
	t.Setenv("BENCHCI_TEST_SETTING", "")
	t.Setenv("RA8CI_TEST_SETTING", "alias")
	value, set := Lookup("TEST_SETTING")
	if !set || value != "alias" {
		t.Fatalf("Lookup() = %q, %v, want alias", value, set)
	}
}
