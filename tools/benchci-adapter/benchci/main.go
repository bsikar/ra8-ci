// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Command benchci runs the engine's command surface with the integration's
// Proxmox driver registered on the supply seam. Importing the proxmox package
// registers the "proxmox" driver via labsupply.Register before main runs.
package main

import (
	"os"

	benchcli "github.com/bsikar/benchci/cli"

	_ "github.com/bsikar/ra8-ci/tools/benchci-adapter/proxmox"
)

func main() {
	os.Exit(benchcli.Main(os.Args[1:]))
}
