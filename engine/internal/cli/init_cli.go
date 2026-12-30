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

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

const (
	// initPinnedOpenTofuVersion tracks the OpenTofu version pinned in infra/terraform/README.md.
	initPinnedOpenTofuVersion = "1.13.0"
	// initPinnedListenerVersion tracks the GitHub Actions runner/listener version pinned in infra/images/manifest.json.
	initPinnedListenerVersion = "2.336.0"
)

const initDefaultTasksJSON = `{
  "schema_version": 1,
  "tasks": [
    {
      "name": "smoke",
      "version": 1,
      "tier": "required",
      "scope": "safe-local-read-only",
      "os": ["linux", "darwin", "windows"],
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

// initDefaultControllerJSON is a minimal local container controller example
// without OpenBao, OpenTofu/Terraform, or SeaweedFS state-backend boilerplate.
const initDefaultControllerJSON = `{
  "actor": "ra8-ci-controller",
  "repository_root": "/abs/path/to/repo",
  "runtime_directory": "/var/lib/ra8-ci/controller",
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
  "unclaimed_lease_seconds": 600,
  "policy": {
    "repository": "example-repo",
    "labels": ["ra8-ci-linux"],
    "workflow_rules": [
      {
        "workflow_ref": "example-org/example-repo/.github/workflows/ci.yml@refs/heads/main",
        "events": ["pull_request", "push"],
        "job_names": ["smoke"]
      }
    ]
  },
  "runner_package": {
    "archive_path": "/opt/ra8-ci/actions-runner.tar.gz",
    "archive_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "agent_binary_path": "/usr/local/bin/ra8-ci",
    "agent_binary_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "listener_version": "` + initPinnedListenerVersion + `"
  }
}
`

// initTerraformControllerJSON is an optional full controller template with
// OpenBao, OpenTofu, and mTLS state-backend fields synced to repo pins.
const initTerraformControllerJSON = `{
  "actor": "ra8-ci-controller",
  "repository_root": "/abs/path/to/repo",
  "runtime_directory": "/var/lib/ra8-ci/controller",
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
  "openbao_secret_path": "ra8-ci/runner",
  "terraform_binary_path": "/usr/local/bin/tofu",
  "terraform_version": "` + initPinnedOpenTofuVersion + `",
  "wrapper_home": "/var/lib/ra8-ci/wrapper",
  "unclaimed_lease_seconds": 600,
  "state_backend": {
    "server_url": "https://127.0.0.1:9000",
    "client_certificate_file": "/etc/ra8-ci/state-client.crt",
    "client_private_key_file": "/etc/ra8-ci/state-client.key",
    "server_ca_bundle_file": "/etc/ra8-ci/state-ca.crt"
  },
  "policy": {
    "repository": "example-repo",
    "labels": ["ra8-ci-linux"],
    "workflow_rules": [
      {
        "workflow_ref": "example-org/example-repo/.github/workflows/ci.yml@refs/heads/main",
        "events": ["pull_request", "push"],
        "job_names": ["smoke"]
      }
    ]
  },
  "runner_package": {
    "archive_path": "/opt/ra8-ci/actions-runner.tar.gz",
    "archive_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "agent_binary_path": "/usr/local/bin/ra8-ci",
    "agent_binary_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "listener_version": "` + initPinnedListenerVersion + `"
  }
}
`

func initCommand(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", "", "Target repository root (defaults to current directory or Git top-level)")
	force := fs.Bool("force", false, "Overwrite existing .ra8-ci scaffold files")
	withTerraform := fs.Bool("with-terraform", false, "Include optional OpenBao, OpenTofu, and state-backend fields in controller.example.json")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		fmt.Fprintln(stderr, "ra8-ci:", err)
		return 2
	} else if helped {
		return 0
	}
	if fs.NArg() != 0 {
		return usageError("init takes no positional arguments")
	}
	targetRoot := strings.TrimSpace(*dir)
	if targetRoot == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(stderr, "ra8-ci:", err)
			return 1
		}
		targetRoot = cwd
	}
	absRoot, err := filepath.Abs(targetRoot)
	if err != nil {
		fmt.Fprintln(stderr, "ra8-ci:", err)
		return 1
	}
	ciDir := filepath.Join(absRoot, ".ra8-ci")
	digest, err := catalog.CanonicalDigest([]byte(initDefaultTasksJSON))
	if err != nil {
		fmt.Fprintln(stderr, "ra8-ci: internal default catalog invalid:", err)
		return 1
	}
	controllerExample := initDefaultControllerJSON
	if *withTerraform {
		controllerExample = initTerraformControllerJSON
	}
	files := []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{name: "tasks.json", content: initDefaultTasksJSON, mode: 0644},
		{name: "sha256.txt", content: digest + "\n", mode: 0644},
		{name: "deployment.yaml", content: initDefaultDeploymentYAML, mode: 0644},
		{name: "controller.example.json", content: controllerExample, mode: 0644},
	}
	if !*force {
		for _, f := range files {
			p := filepath.Join(ciDir, f.name)
			if _, err := os.Stat(p); err == nil {
				fmt.Fprintf(stderr, "ra8-ci: %s already exists (pass --force to overwrite)\n", p)
				return 1
			}
		}
	}
	if err := os.MkdirAll(ciDir, 0755); err != nil {
		fmt.Fprintln(stderr, "ra8-ci:", err)
		return 1
	}
	for _, f := range files {
		p := filepath.Join(ciDir, f.name)
		if err := os.WriteFile(p, []byte(f.content), f.mode); err != nil {
			fmt.Fprintln(stderr, "ra8-ci:", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "Initialized ra8-ci workspace in %s\n", ciDir)
	fmt.Fprintf(stdout, "Catalog digest: %s\n", digest)
	fmt.Fprintln(stdout, "Next steps:")
	fmt.Fprintln(stdout, "  ra8-ci doctor")
	fmt.Fprintln(stdout, "  ra8-ci tasks")
	fmt.Fprintln(stdout, "  ra8-ci smoke")
	return 0
}
