//go:build !linux && !windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"errors"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

// hostFacts fails closed on an unsupported host OS.
func hostFacts() (protocol.HostFacts, error) {
	return protocol.HostFacts{}, errors.New("agent host facts unsupported on this OS")
}
