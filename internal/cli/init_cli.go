// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bsikar/benchci/internal/catalog"
)

const initDefaultTasksJSON = `{
  "schema_version": 1,
  "tasks": [
    {
      "name": "smoke",
      "version": 1,
      "tier": "required",
      "scope": "safe-local-read-only",
      "os": ["linux"],
      "capabilities": [],
      "args_schema": {
        "positional": [],
        "flags": []
      },
      "deadline_seconds": 300,
      "board_policy": "none",
      "steps": [
        {
          "name": "terminology-selftest",
          "program": "ra8ci:inclusive-terminology-commits",
          "args": ["--selftest"]
        }
      ],
      "outputs": [],
      "retry": {
        "max_attempts": 1
      },
      "resource_hints": {}
    }
  ]
}
`

const initDefaultDeploymentYAML = `version: 1
# Map board IDs to allowed owner/repository slugs for HIL leases.
board_repositories: {}
# Optional emulator/probe bindings per target board:
# targets:
#   example-board:
#     emulator_target: example-part
#     probe_serial: "000000000"
`

const initDefaultControllerJSON = `{
  "actor": "benchci-controller",
  "repository_root": "/abs/path/to/repo",
  "runtime_directory": "/var/lib/benchci/controller",
  "provider": "container",
  "provider_config": {
    "runtime": "podman",
    "image": "docker.io/library/debian:bookworm-slim",
    "network": "none",
    "allowed_slots": ["slot-1", "slot-2"],
    "cpus": 2,
    "memory_mb": 2048
  },
  "cleanup_approval_id": "00000000-0000-4000-8000-000000000001",
  "openbao_kv_mount": "secret",
  "openbao_secret_path": "benchci/runner",
  "terraform_binary_path": "/usr/local/bin/tofu",
  "terraform_version": "1.9.0",
  "wrapper_home": "/var/lib/benchci/wrapper",
  "unclaimed_lease_seconds": 600,
  "state_backend": {
    "server_url": "https://127.0.0.1:9000",
    "client_certificate_file": "/etc/benchci/state-client.crt",
    "client_private_key_file": "/etc/benchci/state-client.key",
    "server_ca_bundle_file": "/etc/benchci/state-ca.crt"
  },
  "policy": {
    "repository": "example-repo",
    "labels": ["benchci-linux"],
    "workflow_rules": [
      {
        "workflow_ref": "example-org/example-repo/.github/workflows/ci.yml@refs/heads/main",
        "events": ["pull_request", "push"],
        "job_names": ["smoke"]
      }
    ]
  },
  "runner_package": {
    "archive_path": "/opt/benchci/actions-runner.tar.gz",
    "archive_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "agent_binary_path": "/usr/local/bin/benchci",
    "agent_binary_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "listener_version": "2.322.0"
  }
}
`

func initCommand(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "Target repository root (defaults to current directory or Git top-level)")
	force := fs.Bool("force", false, "Overwrite existing .benchci scaffold files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return usageError("init takes no positional arguments")
	}
	targetRoot := strings.TrimSpace(*dir)
	if targetRoot == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(stderr, "benchci:", err)
			return 1
		}
		targetRoot = cwd
	}
	absRoot, err := filepath.Abs(targetRoot)
	if err != nil {
		fmt.Fprintln(stderr, "benchci:", err)
		return 1
	}
	benchciDir := filepath.Join(absRoot, ".benchci")
	digest, err := catalog.CanonicalDigest([]byte(initDefaultTasksJSON))
	if err != nil {
		fmt.Fprintln(stderr, "benchci: internal default catalog invalid:", err)
		return 1
	}
	files := []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{name: "tasks.json", content: initDefaultTasksJSON, mode: 0644},
		{name: "sha256.txt", content: digest + "\n", mode: 0644},
		{name: "deployment.yaml", content: initDefaultDeploymentYAML, mode: 0644},
		{name: "controller.example.json", content: initDefaultControllerJSON, mode: 0644},
	}
	if !*force {
		for _, f := range files {
			p := filepath.Join(benchciDir, f.name)
			if _, err := os.Stat(p); err == nil {
				fmt.Fprintf(stderr, "benchci: %s already exists (pass --force to overwrite)\n", p)
				return 1
			}
		}
	}
	if err := os.MkdirAll(benchciDir, 0755); err != nil {
		fmt.Fprintln(stderr, "benchci:", err)
		return 1
	}
	for _, f := range files {
		p := filepath.Join(benchciDir, f.name)
		if err := os.WriteFile(p, []byte(f.content), f.mode); err != nil {
			fmt.Fprintln(stderr, "benchci:", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "Initialized BenchCI workspace in %s\n", benchciDir)
	fmt.Fprintf(stdout, "Catalog digest: %s\n", digest)
	fmt.Fprintln(stdout, "Next steps:")
	fmt.Fprintln(stdout, "  benchci doctor")
	fmt.Fprintln(stdout, "  benchci tasks")
	fmt.Fprintln(stdout, "  benchci smoke")
	return 0
}
