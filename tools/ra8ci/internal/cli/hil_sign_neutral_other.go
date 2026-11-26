//go:build !linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"errors"

	"benchci/internal/neutral"
)

func openNeutralObserver(string) (neutral.NeutralObserver, error) {
	return nil, errors.New("neutral hardware observation is supported only on Linux")
}
