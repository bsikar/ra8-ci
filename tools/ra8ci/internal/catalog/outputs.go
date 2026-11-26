// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"path/filepath"
	"strings"
)

// ValidOutputPattern judges one declared output entry. A plain entry is a
// checkout-relative artifact path; a glob entry adds the metacharacters Go's
// filepath.Glob expands, and every rule a checkout-relative path must meet
// still holds: relative, traversal-free, printable ASCII, short enough to be
// a name one attempt carries. Whatever an entry expands to is digested by
// the engine as evidence, so a pattern that could name something outside
// the checkout is refused here rather than trusted to behave at collection
// time. "*" in Go's Glob never crosses a separator, so one entry stays
// inside the directory level it declares.
func ValidOutputPattern(pattern string) bool {
	if pattern == "" || len(pattern) > 512 ||
		filepath.IsAbs(pattern) || strings.Contains(pattern, "\\") {
		return false
	}
	for _, char := range pattern {
		if char < 0x21 || char > 0x7e || strings.ContainsRune(":\"<>|", char) {
			return false
		}
	}
	for _, segment := range strings.Split(pattern, "/") {
		if segment == ".." {
			return false
		}
	}
	return true
}

// IsOutputGlob reports whether one output entry is a glob to expand at
// collection time rather than a plain path to open as-is.
func IsOutputGlob(pattern string) bool {
	return strings.ContainsAny(pattern, "*?[")
}
