// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Command benchci runs the engine's command surface with the integration's
// Proxmox adapter registered on the supply seam. Importing the adapter package
// sets labsupply.New and labsupply.VMIDAllowed before any command runs.
package main

import (
	"os"

	benchcli "benchci/cli"

	_ "github.com/bsikar/ra8-ci/tools/benchci-adapter/proxmox"
)

func main() {
	os.Exit(benchcli.Main(os.Args[1:]))
}
