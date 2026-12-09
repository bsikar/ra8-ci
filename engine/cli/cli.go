// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package cli exposes the engine's command surface to integration builds: a
// checkout that supplies the controller adapter imports its adapter package,
// which registers the supply seam, then calls Main.
package cli

import "github.com/bsikar/ra8-ci/engine/internal/cli"

// Main runs the engine's command surface and returns the process exit code.
func Main(args []string) int {
	return cli.Main(args)
}
