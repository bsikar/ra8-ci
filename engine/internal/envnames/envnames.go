// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package envnames resolves configuration environment names under the RA8_CI_*
// prefix.
package envnames

import "os"

// lookup reads name (the un-prefixed setting, for example CATALOG_FILE) under
// RA8_CI_<name>.
func lookup(name string) (value string, set bool) {
	return os.LookupEnv("RA8_CI_" + name)
}

// Get is Lookup with an empty string when unset.
func Get(name string) string {
	value, _ := lookup(name)
	return value
}

// defined reports whether RA8_CI_<name> is set in the process environment.
func defined(name string) bool {
	_, set := lookup(name)
	return set
}

// LookupVariable reads a full environment variable name from the OS.
func LookupVariable(name string) (string, bool) {
	return os.LookupEnv(name)
}

// GetVariable returns a full environment variable's value or the empty string.
func GetVariable(name string) string {
	value, _ := LookupVariable(name)
	return value
}
