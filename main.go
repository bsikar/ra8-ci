// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Command benchci runs reviewed CI tasks, serves the controller, and drives
// workers and board agents. The command surface lives in internal/cli; this
// file stays at the repository root as the build entry (RA8CI-140).
package main

import (
	"os"

	"github.com/bsikar/benchci/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
