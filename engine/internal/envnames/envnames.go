// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package envnames resolves configuration environment names. The engine reads
// its BENCHCI_* names first and accepts the pre-rename RA8CI_* spellings as
// deprecated aliases so the deployed RA8 integration keeps running through the
// cutover. A prefix set to an empty string counts as unconfigured, so an
// explicitly emptied primary name falls back to the alias the way an unset one
// does.
package envnames

import (
	"os"
	"strings"
)

// Lookup reads name (the un-prefixed setting, for example CATALOG_FILE) and
// returns its value, reading BENCHCI_<name> first and RA8CI_<name> as the
// deprecated alias. set reports whether either prefix named the setting.
func Lookup(name string) (value string, set bool) {
	primary, primarySet := os.LookupEnv("BENCHCI_" + name)
	if primary != "" {
		return primary, true
	}
	alias, aliasSet := os.LookupEnv("RA8CI_" + name)
	if alias != "" {
		return alias, true
	}
	if primarySet {
		return "", true
	}
	return "", aliasSet
}

// Get is Lookup with an empty string when neither prefix named the setting.
func Get(name string) string {
	value, _ := Lookup(name)
	return value
}

// Defined reports whether either prefix names the setting.
func Defined(name string) bool {
	_, set := Lookup(name)
	return set
}

// LookupVariable reads an existing full environment variable name. A legacy
// BenchCI name honors the canonical prefix. Other names use the OS unchanged.
func LookupVariable(name string) (string, bool) {
	if setting, ok := strings.CutPrefix(name, "RA8CI_"); ok {
		return Lookup(setting)
	}
	return os.LookupEnv(name)
}

// GetVariable returns a full environment variable's value or the empty string.
func GetVariable(name string) string {
	value, _ := LookupVariable(name)
	return value
}
