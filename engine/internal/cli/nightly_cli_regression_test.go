// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNightlyFuzzTriageSoakRouteCheckParameterization(t *testing.T) {
	ctx := context.Background()

	// 1. nightly fuzz honors --repo and --project.
	var out bytes.Buffer
	err := nightlyCommand(ctx, []string{
		"fuzz",
		"--firmware-dir", "/tmp/fw",
		"--emulator-dir", "/tmp/emu",
		"--repo", "acme/custom-repo",
		"--project", "ACMEPROJ",
		"--dry-run",
	}, &out)
	if err != nil {
		t.Fatalf("nightly fuzz --repo/--project: %v", err)
	}
	var fuzzPlan struct {
		YouTrackProject string `json:"youtrack_project"`
		Targets         []struct {
			Name string `json:"Name"`
			Repo string `json:"Repo"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(out.Bytes(), &fuzzPlan); err != nil {
		t.Fatalf("unmarshal fuzz plan: %v (%s)", err, out.String())
	}
	if fuzzPlan.YouTrackProject != "ACMEPROJ" {
		t.Fatalf("youtrack_project = %q, want ACMEPROJ", fuzzPlan.YouTrackProject)
	}
	for _, tgt := range fuzzPlan.Targets {
		if tgt.Repo != "acme/custom-repo" {
			t.Fatalf("target %s repo = %q, want acme/custom-repo", tgt.Name, tgt.Repo)
		}
	}

	// 2. nightly triage honors --assignee and --project without hardcoding bsikar.
	dir := t.TempDir()
	logFile := filepath.Join(dir, "crash.log")
	if err := os.WriteFile(logFile, []byte("HardFault at 0x20001000\n#0 0x08001234 in step src/cpu.zig:10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RA8_CI_YOUTRACK_ASSIGNEE", "")
	out.Reset()
	if err := nightlyCommand(ctx, []string{
		"triage", "--target", "custom-fuzz", "--repo", "acme/widget",
		"--log", logFile, "--project", "ACME", "--assignee", "alice", "--dry-run", "--json",
	}, &out); err != nil {
		t.Fatalf("nightly triage: %v", err)
	}
	if !strings.Contains(out.String(), `"filing"`) {
		t.Fatalf("unexpected triage JSON: %s", out.String())
	}

	// 3. nightly soak accepts arbitrary board IDs and optional board:task mapping.
	out.Reset()
	if err := nightlyCommand(ctx, []string{
		"soak", "--boards", "custom-ra8m1,nucleo-h7:hil-nucleo-h7", "--dry-run", "--json",
	}, &out); err != nil {
		t.Fatalf("nightly soak custom boards: %v", err)
	}
	var soakPlan struct {
		Boards []struct {
			BoardID  string `json:"board_id"`
			TaskName string `json:"task_name"`
		} `json:"boards"`
	}
	if err := json.Unmarshal(out.Bytes(), &soakPlan); err != nil {
		t.Fatalf("unmarshal soak plan: %v", err)
	}
	if len(soakPlan.Boards) != 2 ||
		soakPlan.Boards[0].BoardID != "custom-ra8m1" || soakPlan.Boards[0].TaskName != "hil-custom-ra8m1" ||
		soakPlan.Boards[1].BoardID != "nucleo-h7" || soakPlan.Boards[1].TaskName != "hil-nucleo-h7" {
		t.Fatalf("unexpected soak boards: %+v", soakPlan.Boards)
	}

	// 4. nightly route-check supports --overflow-providers gcp,container and --gcp-slots / --container-slots / --overflow-slots.
	out.Reset()
	if err := nightlyCommand(ctx, []string{
		"route-check",
		"--provider", "azure",
		"--daily-spend", "24", "--daily-cap", "25",
		"--overflow-providers", "gcp,container",
		"--gcp-slots", "0", "--container-slots", "3",
	}, &out); err != nil {
		t.Fatalf("nightly route-check container overflow: %v", err)
	}
	var dec nightlyRouteDecision
	if err := json.Unmarshal(out.Bytes(), &dec); err != nil {
		t.Fatalf("unmarshal route-check: %v", err)
	}
	if dec.SelectedProvider != "container" || !dec.ReroutedToLocal {
		t.Fatalf("route-check = %+v, want selected_provider=container rerouted=true", dec)
	}

	out.Reset()
	if err := nightlyCommand(ctx, []string{
		"route-check",
		"--provider", "azure",
		"--daily-spend", "5", "--daily-cap", "25",
		"--primary-slots", "0",
		"--overflow-providers", "gcp,proxmox",
		"--overflow-slots", "gcp=2,proxmox=4",
	}, &out); err != nil {
		t.Fatalf("nightly route-check gcp overflow: %v", err)
	}
	var decGCP nightlyRouteDecision
	if err := json.Unmarshal(out.Bytes(), &decGCP); err != nil {
		t.Fatalf("unmarshal route-check gcp: %v", err)
	}
	if decGCP.SelectedProvider != "gcp" {
		t.Fatalf("route-check gcp = %+v, want selected_provider=gcp", decGCP)
	}
}
