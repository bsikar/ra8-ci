// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Command ra8-ci runs the engine's command surface with the integration's
// Proxmox and Azure drivers registered on the supply seam. Blank-importing
// each driver package registers it via labsupply.Register before main runs.
package main

import (
	"os"

	benchcli "github.com/bsikar/ra8-ci/engine/cli"

	_ "github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/azure"
	_ "github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/proxmox"
)

func main() {
	os.Exit(benchcli.Main(os.Args[1:]))
}
