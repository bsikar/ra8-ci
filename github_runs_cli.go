// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

// emptyWhenNil renders an empty list as [] rather than null, so a reader
// diffing two plans sees an empty section instead of a missing one.
func emptyWhenNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
