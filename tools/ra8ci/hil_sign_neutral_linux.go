//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import "github.com/bsikar/ra8ci/internal/neutral"

func openNeutralObserver(profilePath string) (neutral.NeutralObserver, error) {
	return neutral.NewLinuxObserverFromFile(profilePath, neutral.LinuxObserverConfig{
		Gate: neutral.NewSerialGate(),
	})
}
