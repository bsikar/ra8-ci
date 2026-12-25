// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Command ra8-ci runs the engine's command surface with the integration's
// Proxmox, Azure, GCP, and Hyper-V drivers registered on the supply seam.
// Blank-importing each driver package registers it via labsupply.Register
// before main runs.
package main

import (
	"os"

	benchcli "github.com/bsikar/ra8-ci/engine/cli"

	_ "github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/azure"
	_ "github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/gcp"
	_ "github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/hyperv"
	_ "github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/proxmox"
)

func run(args []string) int {
	return benchcli.Main(args)
}

func main() {
	os.Exit(run(os.Args[1:]))
}
