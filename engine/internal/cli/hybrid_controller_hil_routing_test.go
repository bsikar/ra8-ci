// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func TestValidateHILArtifactUploadForbidsCloudProvidersAndChecksJobNames(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "upload.key")
	if err := os.WriteFile(caPath, []byte("TEST-CA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &controllerHILArtifactUploadCfg{
		ServerURL:           "https://10.250.20.10:8445",
		ServerCABundleFile:  caPath,
		UploadKeyFile:       keyPath,
		AllowedWorkflowRefs: []string{"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"},
		AllowedJobNames:     []string{"eil-ek-ra8d2", "eil-fpb-ra8e1", "eil-fpb-ra4t1"},
	}
	if err := validateHILArtifactUploadCfg(cfg); err != nil {
		t.Fatalf("validateHILArtifactUploadCfg(valid) = %v", err)
	}
	for _, cloudProv := range []string{"azure", "gcp", "aws", "Azure"} {
		if err := validateHILArtifactUploadProvider(cloudProv, cfg); err == nil {
			t.Fatalf("validateHILArtifactUploadProvider(%q) succeeded, want error", cloudProv)
		}
	}
	for _, localProv := range []string{"proxmox", "hyperv", "container"} {
		if err := validateHILArtifactUploadProvider(localProv, cfg); err != nil {
			t.Fatalf("validateHILArtifactUploadProvider(%q) = %v, want nil", localProv, err)
		}
	}
	badCfg := *cfg
	badCfg.AllowedJobNames = []string{" eil-ek-ra8d2 "}
	if err := validateHILArtifactUploadCfg(&badCfg); err == nil {
		t.Fatal("expected error for padded allowed_job_names entry")
	}
}

func TestHybridControllerRoutesHILJobsDirectlyToOnPremProxmox(t *testing.T) {
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	devRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"

	pveHIL := hilJobMatcherFromCfg("proxmox", &controllerHILArtifactUploadCfg{
		AllowedWorkflowRefs: []string{mainRef},
		AllowedJobNames:     []string{"eil-ek-ra8d2", "eil-fpb-ra8e1", "eil-fpb-ra4t1"},
	})
	primaryHIL := hilJobMatcherFromCfg("azure", nil)
	gcpHIL := hilJobMatcherFromCfg("gcp", nil)
	hvHIL := hilJobMatcherFromCfg("hyperv", nil)
	fleetRefs, fleetHIL := mergeHILJobMatchers(primaryHIL, gcpHIL, pveHIL, hvHIL)

	var mu sync.RWMutex
	azureH := &recordingHandler{}
	gcpH := &recordingHandler{}
	pveH := &recordingHandler{}
	hvH := &recordingHandler{}
	slots := func(n int) func(context.Context) (int, error) {
		return func(context.Context) (int, error) { return n, nil }
	}

	h := &hybridControllerHandler{
		mu:                    &mu,
		primaryProvider:       "azure",
		primary:               azureH,
		primaryAvailableSlots: slots(1),
		primaryEligibleForJob: combinePrimaryEligibilityProbes(
			hilPrimaryEligibilityProbe("azure", primaryHIL, fleetHIL),
		),
		hilAllowedRefs: fleetRefs,
		overflowTiers: []*overflowTier{
			{
				provider:       "gcp",
				priority:       5,
				slots:          4,
				handler:        gcpH,
				availableSlots: slots(4),
				eligible:       buildOverflowJobEligibilityWithHIL("gcp", fleetHIL, gcpHIL, true),
			},
			{
				provider:       "proxmox",
				priority:       10,
				slots:          6,
				handler:        pveH,
				availableSlots: slots(6),
				eligible:       buildOverflowJobEligibilityWithHIL("proxmox", fleetHIL, pveHIL, true),
			},
			{
				provider:       "hyperv",
				priority:       20,
				slots:          1,
				handler:        hvH,
				availableSlots: slots(1),
				eligible:       buildOverflowJobEligibilityWithHIL("hyperv", fleetHIL, hvHIL, true),
			},
		},
	}

	send := func(jobID, ref, event, displayName string) error {
		return h.Process(context.Background(), github.Message{
			ScaleSetID: 5,
			Assigned: []github.Job{{
				JobID:       jobID,
				WorkflowRef: ref,
				EventName:   event,
				DisplayName: displayName,
			}},
		})
	}

	// 1. HIL-publishing job on main push must skip Azure and GCP, landing straight on Proxmox.
	if err := send("job-1", mainRef, "push", "eil-ek-ra8d2"); err != nil {
		t.Fatalf("main push eil-ek-ra8d2: %v", err)
	}
	// 2. HIL-publishing job on main workflow_dispatch must ALSO land straight on Proxmox.
	if err := send("job-2", mainRef, "workflow_dispatch", "eil-fpb-ra8e1"); err != nil {
		t.Fatalf("main workflow_dispatch eil-fpb-ra8e1: %v", err)
	}
	// 3. Non-HIL job on main push keeps running on Tier 1 Azure.
	if err := send("job-3", mainRef, "push", "test-suites (1)"); err != nil {
		t.Fatalf("main push test-suites (1): %v", err)
	}
	// 4. EIL-only job on dev PR keeps running on Tier 1 Azure.
	if err := send("job-4", devRef, "pull_request", "eil-ek-ra8d2"); err != nil {
		t.Fatalf("dev PR eil-ek-ra8d2: %v", err)
	}

	if len(pveH.assigned) != 2 || pveH.assigned[0] != "job-1" || pveH.assigned[1] != "job-2" {
		t.Fatalf("proxmox assigned = %v, want [job-1 job-2]", pveH.assigned)
	}
	if len(azureH.assigned) != 2 || azureH.assigned[0] != "job-3" || azureH.assigned[1] != "job-4" {
		t.Fatalf("azure assigned = %v, want [job-3 job-4]", azureH.assigned)
	}
	if len(gcpH.assigned) != 0 || len(hvH.assigned) != 0 {
		t.Fatalf("unexpected gcp=%v or hyperv=%v assignments", gcpH.assigned, hvH.assigned)
	}

	// 5. Non-HIL workflow_dispatch still cannot overflow onto Proxmox when restrictDispatchToCloud=true.
	pveElig := buildOverflowJobEligibilityWithHIL("proxmox", fleetHIL, pveHIL, true)
	if pveElig(github.Job{WorkflowRef: devRef, EventName: "workflow_dispatch", DisplayName: "test-suites (1)"}) {
		t.Fatal("non-HIL workflow_dispatch on dev must remain blocked from Proxmox overflow")
	}
	// 6. Hyper-V without hil_artifact_upload must never accept HIL jobs.
	hvElig := buildOverflowJobEligibilityWithHIL("hyperv", fleetHIL, hvHIL, true)
	if hvElig(github.Job{WorkflowRef: mainRef, EventName: "push", DisplayName: "eil-fpb-ra4t1"}) {
		t.Fatal("non-HIL Hyper-V tier must reject HIL-authorized jobs")
	}
}
