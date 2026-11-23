//go:build !linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

func custodianNeutralHelperAvailable(string) (bool, error) {
	return false, nil
}
