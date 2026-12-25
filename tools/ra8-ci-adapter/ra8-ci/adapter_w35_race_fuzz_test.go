// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestAdapterMainHelperProcessW35(t *testing.T) {
	if os.Getenv("RA8CI_W35_EXEC_MAIN") != "1" {
		return
	}
	os.Args = []string{"ra8-ci", "unknown-subcommand-w35"}
	main()
}

func TestAdapterMainSubprocessExitAndDriverSurfaceW35(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdapterMainHelperProcessW35$")
	cmd.Env = append(os.Environ(), "RA8CI_W35_EXEC_MAIN=1")
	err := cmd.Run()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("subprocess main() err = %v, want exit code 2", err)
	}

	for _, args := range [][]string{
		{},
		{"-h"},
		{"--help"},
		{"help"},
		{"nonexistent-w35-cmd", "--bad-flag"},
	} {
		code := run(args)
		if code != 0 && code != 2 {
			t.Fatalf("run(%v) = %d, want 0 or 2", args, code)
		}
	}

	expectedDrivers := []string{"azure", "gcp", "hyperv", "proxmox"}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for step := 0; step < 8; step++ {
				name := expectedDrivers[(id+step)%len(expectedDrivers)]
				drv, found := labsupply.Lookup(name)
				if !found || drv == nil {
					t.Errorf("labsupply.Lookup(%q) = (%v, %t), want registered", name, drv, found)
					return
				}
				if _, err := drv.ResolveConfig(json.RawMessage(`{}`)); err == nil {
					t.Errorf("driver %q accepted empty JSON config", name)
				}
				if _, err := drv.ResolveConfig(json.RawMessage(`not-json`)); err == nil {
					t.Errorf("driver %q accepted malformed JSON", name)
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzAdapterCLIRunW35(f *testing.F) {
	f.Add("unknown-cmd", "--flag", "azure", `{}`)
	f.Add("help", "", "gcp", `{"project_id":""}`)
	f.Add("--version", "", "hyperv", `{"hosts":[]}`)
	f.Add("", "", "proxmox", `{"node":""}`)

	f.Fuzz(func(t *testing.T, cmdName, arg, driverName, rawCfg string) {
		if len(cmdName) > 64 || len(arg) > 64 || len(rawCfg) > 2048 {
			return
		}
		if cmdName == "" || cmdName[0] == '-' || cmdName == "unknown-cmd" {
			_ = run([]string{cmdName, arg})
		}
		if d, ok := labsupply.Lookup(driverName); ok && d != nil {
			_, _ = d.ResolveConfig(json.RawMessage(rawCfg))
		}
	})
}
