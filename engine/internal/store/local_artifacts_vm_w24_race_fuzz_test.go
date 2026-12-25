// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

func TestStoreArtifactChunkCloseAndVMSafetyRaceW24(t *testing.T) {
	if outs := artifactOutcomes(); len(outs) != 2 {
		t.Fatalf("artifactOutcomes = %v", outs)
	}
	sha := strings.Repeat("a", 64)
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	chunk := protocol.ArtifactChunk{StepName: "build", Sequence: 1, Offset: 0, SHA256: sha}
	if out, err := artifactChunkWrite(chunk, 128, heldArtifact{}, heldChunk{}); err != nil || out != artifactAccepted {
		t.Fatalf("first chunk = (%v, %v)", out, err)
	}
	if _, err := artifactChunkWrite(chunk, 0, heldArtifact{}, heldChunk{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero length chunk = %v", err)
	}
	if _, err := artifactChunkWrite(chunk, 128, heldArtifact{Exists: true, StepKey: "other"}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong step chunk = %v", err)
	}
	if out, err := artifactChunkWrite(chunk, 128, heldArtifact{Exists: true, StepKey: "build"}, heldChunk{Exists: true, Offset: 0, SHA256: sha, Length: 128}); err != nil || out != artifactDuplicate {
		t.Fatalf("duplicate chunk = (%v, %v)", out, err)
	}
	if _, err := artifactChunkWrite(chunk, 128, heldArtifact{Exists: true, StepKey: "build"}, heldChunk{Exists: true, Offset: 0, SHA256: strings.Repeat("b", 64), Length: 128}); !errors.Is(err, ErrConflict) {
		t.Fatalf("altered replay chunk = %v", err)
	}
	if _, err := artifactChunkWrite(chunk, 128, heldArtifact{Exists: true, StepKey: "build", Closed: true}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("closed artifact chunk = %v", err)
	}
	if _, err := artifactChunkWrite(protocol.ArtifactChunk{StepName: "build", Sequence: 3, Offset: 0}, 128, heldArtifact{Exists: true, StepKey: "build", Chunks: 1}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("out-of-order chunk = %v", err)
	}
	if _, err := artifactChunkWrite(protocol.ArtifactChunk{StepName: "build", Sequence: 2, Offset: 999}, 128, heldArtifact{Exists: true, StepKey: "build", Chunks: 1, TotalBytes: 128}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("gap offset chunk = %v", err)
	}

	manifest := protocol.ArtifactManifest{
		StepName:      "build",
		FinalSequence: 1,
		TotalBytes:    128,
		SHA256:        sha,
		CapturedAt:    t0,
	}
	openArt := heldArtifact{Exists: true, StepKey: "build", Chunks: 1, TotalBytes: 128, SHA256: sha, CapturedAt: t0}
	if out, err := artifactClose(manifest, openArt, sha); err != nil || out != artifactAccepted {
		t.Fatalf("artifactClose valid = (%v, %v)", out, err)
	}
	closedArt := openArt
	closedArt.Closed = true
	if out, err := artifactClose(manifest, closedArt, sha); err != nil || out != artifactDuplicate {
		t.Fatalf("artifactClose duplicate = (%v, %v)", out, err)
	}
	for i, tc := range []struct {
		m protocol.ArtifactManifest
		a heldArtifact
		d string
	}{
		{manifest, heldArtifact{}, sha},
		{manifest, heldArtifact{Exists: true, StepKey: "other"}, sha},
		{protocol.ArtifactManifest{StepName: "build", FinalSequence: 2, TotalBytes: 128, SHA256: sha, CapturedAt: t0}, openArt, sha},
		{protocol.ArtifactManifest{StepName: "build", FinalSequence: 1, TotalBytes: 99, SHA256: sha, CapturedAt: t0}, openArt, sha},
		{manifest, openArt, strings.Repeat("b", 64)},
		{protocol.ArtifactManifest{StepName: "build", FinalSequence: 1, TotalBytes: 128, SHA256: sha, CapturedAt: t0.Add(time.Minute)}, closedArt, sha},
	} {
		if _, err := artifactClose(tc.m, tc.a, tc.d); !errors.Is(err, ErrConflict) {
			t.Errorf("bad artifactClose[%d] = %v, want ErrConflict", i, err)
		}
	}

	// validTerraformObservedState matrix
	for _, tc := range []struct {
		kind, outcome string
		hasVM, absent bool
		status        string
		want          bool
	}{
		{"clone", "succeeded", true, false, "stopped", true},
		{"clone", "failed", false, true, "", true},
		{"start", "succeeded", true, false, "running", true},
		{"start", "failed", true, false, "stopped", true},
		{"stop", "succeeded", true, false, "stopped", true},
		{"stop", "failed", true, false, "running", true},
		{"destroy", "succeeded", false, true, "", true},
		{"destroy", "failed", true, false, "stopped", true},
		{"bogus", "succeeded", true, false, "stopped", false},
	} {
		if got := validTerraformObservedState(tc.kind, tc.outcome, tc.hasVM, tc.absent, tc.status); got != tc.want {
			t.Errorf("validTerraformObservedState(%+v) = %v", tc, got)
		}
	}

	// validateVMSafety
	evID, _ := NewID()
	appID, _ := NewID()
	sha40 := strings.Repeat("c", 40)
	if err := validateVMSafety(t0, "clone", RunnerVMSafetyEvidence{}); err != nil {
		t.Fatalf("clone safety should be no-op, got %v", err)
	}
	stopProof := RunnerVMSafetyEvidence{EvidenceID: evID, ObservedAt: t0, Drained: true, NoActiveJob: true}
	if err := validateVMSafety(t0, "stop", stopProof); err != nil {
		t.Fatalf("valid stop proof = %v", err)
	}
	destroyProof := stopProof
	destroyProof.RunnerDeregistered = true
	destroyProof.ApprovalID = appID
	destroyProof.ExpectedConfigDigest = sha40
	if err := validateVMSafety(t0, "destroy", destroyProof); err != nil {
		t.Fatalf("valid destroy proof = %v", err)
	}
	if err := validateVMSafety(t0, "destroy", stopProof); !errors.Is(err, ErrDenied) {
		t.Fatalf("destroy without deregistered = %v", err)
	}
	staleProof := stopProof
	staleProof.ObservedAt = t0.Add(-20 * time.Second)
	if err := validateVMSafety(t0, "stop", staleProof); !errors.Is(err, ErrDenied) {
		t.Fatalf("stale stop proof = %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = artifactChunkWrite(chunk, 128, heldArtifact{}, heldChunk{})
			_, _ = artifactClose(manifest, openArt, sha)
			_ = validateVMSafety(t0, "destroy", destroyProof)
		}()
	}
	wg.Wait()
}

func TestStoreValidateLocalRunBoundariesAndRaceW24(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(5 * time.Second)
	sha64 := strings.Repeat("a", 64)
	sha40 := strings.Repeat("b", 40)
	localID := strings.Repeat("0", 32)

	good := LocalRunInput{
		PrincipalID:        "user@example.test",
		LocalID:            localID,
		PayloadSHA256:      sha64,
		SourceVerification: "verified",
		Repository:         "bsikar/ra8-ci",
		Branch:             "main",
		CommitSHA:          sha40,
		SnapshotSHA256:     sha64,
		CatalogSHA256:      sha64,
		TaskName:           "zig-abi",
		Tier:               "required",
		Scope:              "safe-local-read-only",
		DeadlineSeconds:    60,
		Arguments:          []string{"--fast"},
		StartedAt:          t0,
		FinishedAt:         t1,
		DurationNS:         (5 * time.Second).Nanoseconds(),
		Result:             "succeeded",
		ChildExitCode:      0,
		Steps: []LocalStepInput{
			{
				Key:          "abi",
				Ordinal:      0,
				StartedAt:    t0,
				EndedAt:      t1,
				DurationNS:   (5 * time.Second).Nanoseconds(),
				ExitCode:     0,
				StdoutSHA256: sha64,
				StderrSHA256: sha64,
				StdoutBytes:  10,
				StderrBytes:  0,
			},
		},
	}
	if err := validateLocalRun(good); err != nil {
		t.Fatalf("valid validateLocalRun = %v", err)
	}
	for i, mutate := range []func(*LocalRunInput){
		func(r *LocalRunInput) { r.PrincipalID = "" },
		func(r *LocalRunInput) { r.LocalID = "short" },
		func(r *LocalRunInput) { r.SourceVerification = "unverified" },
		func(r *LocalRunInput) { r.Result = "succeeded"; r.ChildExitCode = 1 },
		func(r *LocalRunInput) { r.Result = "bogus" },
		func(r *LocalRunInput) { r.Steps = []LocalStepInput{{Ordinal: 1, Key: "abi"}} },
		func(r *LocalRunInput) {
			s := good.Steps[0]
			s.TimedOut, s.Cancelled = true, true
			r.Steps = []LocalStepInput{s}
		},
	} {
		cand := good
		mutate(&cand)
		if err := validateLocalRun(cand); !errors.Is(err, ErrInvalid) {
			t.Errorf("badLocalRun[%d] = %v, want ErrInvalid", i, err)
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := validateLocalRun(good); err != nil {
				t.Errorf("concurrent validateLocalRun: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzStoreArtifactChunkAndLocalRunW24(f *testing.F) {
	f.Add("build", int64(1), int64(0), int64(64), "clone", "succeeded")
	f.Add("", int64(0), int64(-1), int64(0), "destroy", "failed")
	f.Add("step", int64(2), int64(128), int64(128), "bogus", "other")

	sha := strings.Repeat("a", 64)
	f.Fuzz(func(t *testing.T, step string, seq, offset, length int64, kind, outcome string) {
		_, _ = artifactChunkWrite(
			protocol.ArtifactChunk{StepName: step, Sequence: seq, Offset: offset, SHA256: sha},
			length,
			heldArtifact{Exists: true, StepKey: "build", Chunks: 1, TotalBytes: 128},
			heldChunk{},
		)
		_ = validTerraformObservedState(kind, outcome, seq%2 == 0, offset%2 == 0, step)
	})
}
