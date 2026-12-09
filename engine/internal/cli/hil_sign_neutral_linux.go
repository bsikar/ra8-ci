//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import "github.com/bsikar/ra8-ci/engine/internal/neutral"

func openNeutralObserver(profilePath string) (neutral.NeutralObserver, error) {
	return neutral.NewLinuxObserverFromFile(profilePath, neutral.LinuxObserverConfig{
		Gate: neutral.NewSerialGate(),
	})
}
