//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRunnerNetworkLifecycle(t *testing.T) {
	t.Setenv("RA8_TOFU_GUEST_PROFILE", "windows")
	t.Setenv("RA8_TOFU_GUEST_VM_ID", "1")
	t.Setenv("RA8_LAB_NODE", "wrong")
	t.Setenv("RA8_LAB_NETWORK_APPROVED", "0")
	t.Setenv("RA8_LAB_EGRESS_APPROVED", "0")

	const runID = "0000000000000001"
	for _, tc := range []struct {
		name, policy, action, want string
		fails                      bool
	}{
		{"owned bridge reused", "", "up", "", false},
		{"absent bridge brought up", "print('vmbr25 is not the active bridge owned by this recipe run'); raise SystemExit(1)", "up", "up\n", false},
		{"owned bridge torn down", "", "down", "down\n", false},
		{"absent bridge left down", "print('vmbr25 is not the active bridge owned by this recipe run'); raise SystemExit(1)", "down", "", false},
		{"unknown ownership blocks setup", "raise SystemExit(2)", "up", "", true},
		{"unknown ownership blocks teardown", "raise SystemExit(2)", "down", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			recipes := filepath.Join(root, "infra", "terraform")
			if err := os.MkdirAll(recipes, 0o700); err != nil {
				t.Fatal(err)
			}
			policy := "import sys\nassert sys.argv[1:] == ['--profile', 'linux', '--vm-id', '9020', 'check-network', '0000000000000001']\n" + tc.policy
			if err := os.WriteFile(filepath.Join(recipes, "lab-guest-policy.py"), []byte(policy), 0o600); err != nil {
				t.Fatal(err)
			}
			script := `#!/bin/sh
set -eu
[ "$#" = 3 ]
[ "$1" = network ]
[ "$3" = 0000000000000001 ]
[ "$RA8_TOFU_GUEST_PROFILE" = linux ]
[ "$RA8_TOFU_GUEST_VM_ID" = 9020 ]
[ "$RA8_LAB_NODE" = pve2 ]
[ "$RA8_LAB_NETWORK_APPROVED" = 1 ]
[ "$RA8_LAB_EGRESS_APPROVED" = 1 ]
printf '%s\n' "$2" >> "$(dirname "$0")/actions"
`
			if err := os.WriteFile(filepath.Join(recipes, "lab-guest.sh"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			var err error
			if tc.action == "down" {
				err = ensureLabNetworkDown(context.Background(), root, "linux", "pve2", "vmbr25", runID, "9020")
			} else {
				err = ensureLabNetworkUp(context.Background(), root, "linux", "pve2", "vmbr25", runID, "9020")
			}
			if (err != nil) != tc.fails {
				t.Fatalf("network %s error = %v, want failure %v", tc.action, err, tc.fails)
			}
			actions, err := os.ReadFile(filepath.Join(recipes, "actions"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if string(actions) != tc.want {
				t.Fatalf("actions = %q, want %q", actions, tc.want)
			}
		})
	}
}

func TestRunnerNetworkWindowsProfile(t *testing.T) {
	const runID = "0000000000000001"
	root := t.TempDir()
	recipes := filepath.Join(root, "infra", "terraform")
	if err := os.MkdirAll(recipes, 0o700); err != nil {
		t.Fatal(err)
	}
	policy := "import sys\nassert sys.argv[1:] == ['--profile', 'windows', '--vm-id', '9021', 'check-network', '0000000000000001']\nprint('vmbr19 is not the active bridge owned by this recipe run'); raise SystemExit(1)\n"
	if err := os.WriteFile(filepath.Join(recipes, "lab-guest-policy.py"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
set -eu
[ "$RA8_TOFU_GUEST_PROFILE" = windows ]
[ "$RA8_TOFU_GUEST_VM_ID" = 9021 ]
`
	if err := os.WriteFile(filepath.Join(recipes, "lab-guest.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureLabNetworkUp(context.Background(), root, "windows", "pve1", "vmbr19", runID, "9021"); err != nil {
		t.Fatalf("windows ensureLabNetworkUp failed: %v", err)
	}
}
