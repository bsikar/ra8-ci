// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestPinBotEnvAliasesAndHumanReadableOutput(t *testing.T) {
	// 1. RA8_CI_PIN_BOT_* aliases take precedence over RA8_PIN_BOT_* and work standalone.
	t.Setenv("RA8_PIN_BOT_TOKEN", "legacy-token")
	t.Setenv("RA8_CI_PIN_BOT_TOKEN", "")
	if got := pinBotEnv("TOKEN"); got != "legacy-token" {
		t.Fatalf("pinBotEnv(TOKEN) fallback = %q, want legacy-token", got)
	}
	t.Setenv("RA8_CI_PIN_BOT_TOKEN", "new-ci-token")
	if got := pinBotEnv("TOKEN"); got != "new-ci-token" {
		t.Fatalf("pinBotEnv(TOKEN) preferred = %q, want new-ci-token", got)
	}
	if _, err := pinBotGitHubFromEnv(); err != nil {
		t.Fatalf("pinBotGitHubFromEnv with RA8_CI_PIN_BOT_TOKEN failed: %v", err)
	}

	// 2. Human-readable output when --json is false (not JSON!).
	var out, errBuf bytes.Buffer
	if err := runPinBotCommand(context.Background(), []string{
		"wave1", "--leaf-repo", "bsikar/zig-mcp", "--tag", "v0.1.0", "--dry-run",
	}, &out, &errBuf); err != nil {
		t.Fatalf("wave1 text dry-run failed: %v", err)
	}
	txt := strings.TrimSpace(out.String())
	if strings.HasPrefix(txt, "{") {
		t.Fatalf("wave1 without --json emitted JSON: %s", txt)
	}
	if !strings.Contains(txt, "wave1 (dry-run):") || !strings.Contains(txt, "bsikar/zig-mcp@v0.1.0") {
		t.Fatalf("unexpected wave1 text output: %s", txt)
	}

	// 3. parity-dispatch without --json emits text; with --json emits valid JSON.
	const tmHash = "ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN"
	out.Reset()
	errBuf.Reset()
	if err := runPinBotCommand(context.Background(), []string{
		"parity-dispatch",
		"--sha", "0123456789abcdef0123456789abcdef01234567",
		"--zig-hash", tmHash,
		"--workflow-file", "custom-parity.yml",
		"--dry-run",
	}, &out, &errBuf); err != nil {
		t.Fatalf("parity-dispatch text dry-run failed: %v", err)
	}
	ptxt := strings.TrimSpace(out.String())
	if strings.HasPrefix(ptxt, "{") {
		t.Fatalf("parity-dispatch without --json emitted JSON: %s", ptxt)
	}
	if !strings.Contains(ptxt, "parity-dispatch (dry-run):") || !strings.Contains(ptxt, "workflow=custom-parity.yml") {
		t.Fatalf("unexpected parity-dispatch text output: %s", ptxt)
	}

	out.Reset()
	errBuf.Reset()
	if err := runPinBotCommand(context.Background(), []string{
		"parity-dispatch",
		"--sha", "0123456789abcdef0123456789abcdef01234567",
		"--zig-hash", tmHash,
		"--workflow-file", "custom-parity.yml",
		"--dry-run",
		"--json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("parity-dispatch json dry-run failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("parity-dispatch --json invalid JSON: %v (%s)", err, out.String())
	}
	if parsed["workflow_file"] != "custom-parity.yml" {
		t.Fatalf("workflow_file = %v, want custom-parity.yml", parsed["workflow_file"])
	}
}
