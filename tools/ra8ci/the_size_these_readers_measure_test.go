// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"strings"
	"testing"
)

// paddedToExactly returns head + padding + tail sized to exactly size bytes.
//
// The padding is JSON whitespace placed INSIDE the object, before its closing
// brace, so the document stays valid however long it grows. That is what lets
// a test hand a reader a document it can actually finish decoding while still
// being one byte over the bound, which is the only way the measured refusal
// is reached at all: a document built past the limit is truncated by the
// limit reader and fails as unreadable long before anything is measured.
func paddedToExactly(t *testing.T, head, tail string, size int) string {
	t.Helper()
	padding := size - len(head) - len(tail)
	if padding < 0 {
		t.Fatalf("a %d-byte document cannot hold %d bytes of JSON", size, len(head)+len(tail))
	}
	document := head + strings.Repeat(" ", padding) + tail
	if len(document) != size {
		t.Fatalf("document is %d bytes; want %d", len(document), size)
	}
	return document
}
