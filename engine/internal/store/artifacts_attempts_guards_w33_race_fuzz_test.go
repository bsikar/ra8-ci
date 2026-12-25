// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

func TestStoreArtifactsAttemptsInvariantsAndDemandRaceW33(t *testing.T) {
	now := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)

	// artifactChunkWrite: bounds, step mismatch, duplicate vs altered replay, closed, order, gap, max chunks/bytes.
	chunk := protocol.ArtifactChunk{StepName: "build", Sequence: 1, Offset: 0, SHA256: shaA}
	if out, err := artifactChunkWrite(chunk, 64, heldArtifact{}, heldChunk{}); err != nil || out != artifactAccepted {
		t.Fatalf("artifactChunkWrite valid = (%q, %v)", out, err)
	}
	if _, err := artifactChunkWrite(chunk, 0, heldArtifact{}, heldChunk{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("artifactChunkWrite len=0 = %v", err)
	}
	if _, err := artifactChunkWrite(chunk, protocol.MaxArtifactChunkBytes+1, heldArtifact{}, heldChunk{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("artifactChunkWrite len>max = %v", err)
	}
	if _, err := artifactChunkWrite(chunk, 64, heldArtifact{Exists: true, StepKey: "other"}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactChunkWrite wrong step = %v", err)
	}
	if out, err := artifactChunkWrite(chunk, 64, heldArtifact{Exists: true, StepKey: "build"}, heldChunk{Exists: true, SHA256: shaA, Offset: 0, Length: 64}); err != nil || out != artifactDuplicate {
		t.Fatalf("artifactChunkWrite dup = (%q, %v)", out, err)
	}
	if _, err := artifactChunkWrite(chunk, 64, heldArtifact{Exists: true, StepKey: "build"}, heldChunk{Exists: true, SHA256: shaB, Offset: 0, Length: 64}); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactChunkWrite altered replay = %v", err)
	}
	if _, err := artifactChunkWrite(chunk, 64, heldArtifact{Exists: true, StepKey: "build", Closed: true}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactChunkWrite already closed = %v", err)
	}
	if _, err := artifactChunkWrite(protocol.ArtifactChunk{StepName: "build", Sequence: 3, Offset: 64, SHA256: shaA}, 64, heldArtifact{Exists: true, StepKey: "build", Chunks: 1, TotalBytes: 64}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactChunkWrite out of order = %v", err)
	}
	if _, err := artifactChunkWrite(protocol.ArtifactChunk{StepName: "build", Sequence: 2, Offset: 128, SHA256: shaA}, 64, heldArtifact{Exists: true, StepKey: "build", Chunks: 1, TotalBytes: 64}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactChunkWrite gap = %v", err)
	}
	if _, err := artifactChunkWrite(protocol.ArtifactChunk{StepName: "build", Sequence: maxAgentArtifactChunks + 1, Offset: 100, SHA256: shaA}, 1, heldArtifact{Exists: true, StepKey: "build", Chunks: maxAgentArtifactChunks, TotalBytes: 100}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactChunkWrite over max chunks = %v", err)
	}
	if _, err := artifactChunkWrite(protocol.ArtifactChunk{StepName: "build", Sequence: 2, Offset: protocol.MaxArtifactBytes, SHA256: shaA}, 1, heldArtifact{Exists: true, StepKey: "build", Chunks: 1, TotalBytes: protocol.MaxArtifactBytes}, heldChunk{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactChunkWrite over max bytes = %v", err)
	}

	// artifactClose & invariants (sameCaptureStamp, closedArtifactMatchesTheManifest).
	manifest := protocol.ArtifactManifest{
		StepName:      "build",
		FinalSequence: 2,
		TotalBytes:    128,
		SHA256:        shaA,
		CapturedAt:    now,
	}
	openArt := heldArtifact{Exists: true, StepKey: "build", Chunks: 2, TotalBytes: 128}
	if out, err := artifactClose(manifest, openArt, shaA); err != nil || out != artifactAccepted {
		t.Fatalf("artifactClose valid = (%q, %v)", out, err)
	}
	if _, err := artifactClose(manifest, heldArtifact{}, shaA); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose missing = %v", err)
	}
	if _, err := artifactClose(manifest, heldArtifact{Exists: true, StepKey: "other"}, shaA); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose wrong step = %v", err)
	}
	if _, err := artifactClose(manifest, heldArtifact{Exists: true, StepKey: "build", Chunks: 1, TotalBytes: 128}, shaA); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose seq mismatch = %v", err)
	}
	if _, err := artifactClose(manifest, heldArtifact{Exists: true, StepKey: "build", Chunks: 2, TotalBytes: 64}, shaA); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose bytes mismatch = %v", err)
	}
	if _, err := artifactClose(manifest, openArt, shaB); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose digest mismatch = %v", err)
	}
	closedArt := heldArtifact{Exists: true, Closed: true, StepKey: "build", Chunks: 2, TotalBytes: 128, SHA256: shaA, CapturedAt: now}
	if out, err := artifactClose(manifest, closedArt, ""); err != nil || out != artifactDuplicate {
		t.Fatalf("artifactClose closed replay = (%q, %v)", out, err)
	}
	if _, err := artifactClose(manifest, heldArtifact{Exists: true, Closed: true, StepKey: "build", Chunks: 3, TotalBytes: 128, SHA256: shaA, CapturedAt: now}, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose closed chunk mismatch = %v", err)
	}
	if _, err := artifactClose(manifest, heldArtifact{Exists: true, Closed: true, StepKey: "build", Chunks: 2, TotalBytes: 128, SHA256: shaB, CapturedAt: now}, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose closed sha mismatch = %v", err)
	}
	if _, err := artifactClose(manifest, heldArtifact{Exists: true, Closed: true, StepKey: "build", Chunks: 2, TotalBytes: 128, SHA256: shaA, CapturedAt: now.Add(time.Second)}, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("artifactClose closed stamp mismatch = %v", err)
	}
	if !sameCaptureStamp(manifest, time.Time{}) {
		t.Fatal("sameCaptureStamp with zero stored time must be true")
	}

	// validAttemptResult & taskResultFor.
	attID, _ := NewID()
	zero := 0
	one := 1
	for i, tc := range []struct {
		in   FinishAttemptInput
		want bool
	}{
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "succeeded", ChildExitCode: &zero, EvidenceComplete: true}, true},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "succeeded", ChildExitCode: &one, EvidenceComplete: true}, false},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "succeeded", ChildExitCode: &zero, EvidenceComplete: false}, false},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "failed", HitDeadline: false}, true},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "failed", HitDeadline: true}, false},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "timed_out", HitDeadline: true}, true},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "timed_out", HitDeadline: false}, false},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "cancelled"}, true},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "preempted"}, true},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "lost"}, true},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "bogus"}, false},
		{FinishAttemptInput{AttemptID: "bad", ActorID: "a", Result: "failed"}, false},
		{FinishAttemptInput{AttemptID: attID, ActorID: "", Result: "failed"}, false},
		{FinishAttemptInput{AttemptID: attID, ActorID: "a", Result: "failed", Reason: strings.Repeat("x", 1025)}, false},
	} {
		if got := validAttemptResult(tc.in); got != tc.want {
			t.Errorf("validAttemptResult[%d] = %v, want %v", i, got, tc.want)
		}
	}
	if taskResultFor("succeeded", false) != "failed" || taskResultFor("succeeded", true) != "succeeded" {
		t.Fatal("taskResultFor unexpected")
	}

	// exitCodesNameAChildThatRan & argumentsAJSONBColumnCanHold.
	if !exitCodesNameAChildThatRan(LocalRunInput{ChildExitCode: -1, Steps: []LocalStepInput{{ExitCode: 0}, {ExitCode: 127}}}) {
		t.Fatal("valid exit codes rejected")
	}
	if exitCodesNameAChildThatRan(LocalRunInput{ChildExitCode: -2}) {
		t.Fatal("out-of-range top-level exit code accepted")
	}
	if exitCodesNameAChildThatRan(LocalRunInput{ChildExitCode: 0, Steps: []LocalStepInput{{ExitCode: -2}}}) {
		t.Fatal("out-of-range step exit code accepted")
	}
	if !argumentsAJSONBColumnCanHold([]string{"--flag", "line1\nline2\tval"}) {
		t.Fatal("valid UTF-8 args rejected")
	}
	if argumentsAJSONBColumnCanHold([]string{"bad\x00nul"}) {
		t.Fatal("NUL byte in argument accepted")
	}
	if argumentsAJSONBColumnCanHold([]string{string([]byte{0xff, 0xfe})}) {
		t.Fatal("invalid UTF-8 argument accepted")
	}

	// demandLabels & DemandSource nil/empty-pool guards.
	if raw, err := demandLabels([]string{"linux", "ra8"}); err != nil || string(raw) != `["linux","ra8"]` {
		t.Fatalf("demandLabels = (%s, %v)", raw, err)
	}
	var nilDS *DemandSource
	if _, err := nilDS.ListOpen(context.Background(), 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil DemandSource.ListOpen = %v", err)
	}
	if err := nilDS.Record(context.Background(), demand.Event{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil DemandSource.Record = %v", err)
	}
	emptyStore := &Store{}
	ds := emptyStore.DemandSource()
	if _, err := ds.ListOpen(context.Background(), 10); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("emptyStore.DemandSource.ListOpen = %v", err)
	}
	if err := ds.Record(context.Background(), demand.Event{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("emptyStore.DemandSource.Record = %v", err)
	}
}

func TestStoreNilPoolGuardMatrixRaceW33(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)
	id, _ := NewID()
	cat := loadIntegrationCatalogW33(t)
	actor := BoardActor{id: "ba", kind: "board_agent", role: "board_agent", boardID: "ek-ra8d2"}

	checkGuards := func(s *Store) {
		if _, err := s.SaveAgentArtifactChunk(ctx, nil, protocol.ArtifactChunk{}); err == nil {
			t.Error("SaveAgentArtifactChunk nil-pool succeeded")
		}
		if _, err := s.CloseAgentArtifact(ctx, nil, protocol.ArtifactManifest{}); err == nil {
			t.Error("CloseAgentArtifact nil-pool succeeded")
		}
		if _, err := s.StartAttempt(ctx, StartAttemptInput{}); err == nil {
			t.Error("StartAttempt nil-pool succeeded")
		}
		if err := s.RecordStep(ctx, StepInput{}); err == nil {
			t.Error("RecordStep nil-pool succeeded")
		}
		if err := s.FinishAttempt(ctx, FinishAttemptInput{}); err == nil {
			t.Error("FinishAttempt nil-pool succeeded")
		}
		if _, err := s.AuthorizeBoardPeer(ctx, nil, "repo", "ek-ra8d2"); err == nil {
			t.Error("AuthorizeBoardPeer nil-pool succeeded")
		}
		if _, err := s.IssueBoardNeutralChallenge(ctx, actor, 1, "release"); err == nil {
			t.Error("IssueBoardNeutralChallenge nil-pool succeeded")
		}
		if _, _, err := s.ApplyBoardCommand(ctx, actor, board.Tick{}, 1, nil, nil, now); err == nil {
			t.Error("ApplyBoardCommand nil-pool succeeded")
		}
		if _, err := s.GetBoard(ctx, "ek-ra8d2"); err == nil {
			t.Error("GetBoard nil-pool succeeded")
		}
		if _, err := s.ReadBoardPinnedArtifact(ctx, actor, id, id, cat); err == nil {
			t.Error("ReadBoardPinnedArtifact nil-pool succeeded")
		}
		if _, err := s.StartBoardHILAttempt(ctx, actor, id, id, StartAttemptInput{}); err == nil {
			t.Error("StartBoardHILAttempt nil-pool succeeded")
		}
		if _, err := s.ClaimNextBoardHILAttempt(ctx, actor, id, StartAttemptInput{}, cat, "bsikar/ra8-firmware"); err == nil {
			t.Error("ClaimNextBoardHILAttempt nil-pool succeeded")
		}
		if err := s.CompleteBoardHILAttempt(ctx, actor, BoardHILCompletion{}, cat, "bsikar/ra8-firmware"); err == nil {
			t.Error("CompleteBoardHILAttempt nil-pool succeeded")
		}
		if _, err := s.ApprovedBoardFixtureProfile(ctx, "ek-ra8d2"); err == nil {
			t.Error("ApprovedBoardFixtureProfile nil-pool succeeded")
		}
		if _, err := s.BeginBoardSegment(ctx, actor, 1, board.Token{}, id, "flash", time.Second, time.Second); err == nil {
			t.Error("BeginBoardSegment nil-pool succeeded")
		}
		if err := s.FinishBoardSegment(ctx, actor, id, board.Token{}, id, "ok"); err == nil {
			t.Error("FinishBoardSegment nil-pool succeeded")
		}
		if _, err := s.ExpiredBoardLeases(ctx, now, 10); err == nil {
			t.Error("ExpiredBoardLeases nil-pool succeeded")
		}
		if _, _, err := s.HeldYieldWork(ctx, board.Snapshot{BoardID: "ek-ra8d2"}); err == nil {
			t.Error("HeldYieldWork nil-pool succeeded")
		}
		if _, err := s.YieldHistory(ctx, board.YieldCohort{}, now); err == nil {
			t.Error("YieldHistory nil-pool succeeded")
		}
		if _, err := s.RequestRunCancellation(ctx, id, "actor"); err == nil {
			t.Error("RequestRunCancellation nil-pool succeeded")
		}
		if _, err := s.CountActiveCloudRunnerVMs(ctx); err == nil {
			t.Error("CountActiveCloudRunnerVMs nil-pool succeeded")
		}
		if _, err := s.CloudSpendSummary(ctx, now); err == nil {
			t.Error("CloudSpendSummary nil-pool succeeded")
		}
		if _, err := s.AuthorizeAnyRepositoryRead(ctx, nil); err == nil {
			t.Error("AuthorizeAnyRepositoryRead nil-pool succeeded")
		}
		if _, err := s.ListDashboardActiveVMs(ctx); err == nil {
			t.Error("ListDashboardActiveVMs nil-pool succeeded")
		}
		if _, err := s.ListDashboardRecentCompletedVMs(ctx, 10); err == nil {
			t.Error("ListDashboardRecentCompletedVMs nil-pool succeeded")
		}
		if _, err := s.ListDashboardProviderStats(ctx); err == nil {
			t.Error("ListDashboardProviderStats nil-pool succeeded")
		}
		if _, err := s.ListDashboardBoards(ctx); err == nil {
			t.Error("ListDashboardBoards nil-pool succeeded")
		}
		if _, err := s.RecordDemandEvent(ctx, demand.Event{}); err == nil {
			t.Error("RecordDemandEvent nil-pool succeeded")
		}
		if _, err := s.GetDemandEvent(ctx, "k"); err == nil {
			t.Error("GetDemandEvent nil-pool succeeded")
		}
		if _, err := s.ListOpenDemand(ctx, 10); err == nil {
			t.Error("ListOpenDemand nil-pool succeeded")
		}
		if _, err := s.ClaimAgentTask(ctx, nil, protocol.HostFacts{}, cat, WorkerSourcePolicy{}); err == nil {
			t.Error("ClaimAgentTask nil-pool succeeded")
		}
		if err := s.AcknowledgeAgentAssignment(ctx, nil, protocol.Ack{}); err == nil {
			t.Error("AcknowledgeAgentAssignment nil-pool succeeded")
		}
		if err := s.SaveAgentLog(ctx, nil, protocol.LogChunk{}); err == nil {
			t.Error("SaveAgentLog nil-pool succeeded")
		}
		if _, err := s.HeartbeatAgentAttempt(ctx, nil, protocol.Heartbeat{}); err == nil {
			t.Error("HeartbeatAgentAttempt nil-pool succeeded")
		}
		if err := s.CompleteAgentAttempt(ctx, nil, protocol.TerminalReceipt{}, cat); err == nil {
			t.Error("CompleteAgentAttempt nil-pool succeeded")
		}
		if _, err := s.ReapAgentAssignments(ctx, cat, 10); err == nil {
			t.Error("ReapAgentAssignments nil-pool succeeded")
		}
		if _, err := s.ClaimAgentReservationTask(ctx, nil, id, protocol.HostFacts{}, cat, WorkerSourcePolicy{}, true); err == nil {
			t.Error("ClaimAgentReservationTask nil-pool succeeded")
		}
		if _, err := s.RunEvents(ctx, id, 0, 10); err == nil {
			t.Error("RunEvents nil-pool succeeded")
		}
		if err := s.SaveGitHubMessageForRepository(ctx, "r", "ss", "s", "m", json.RawMessage(`{}`)); err == nil {
			t.Error("SaveGitHubMessageForRepository nil-pool succeeded")
		}
		if err := s.MarkGitHubMessageProcessedForRepository(ctx, "r", "ss", "s", "m"); err == nil {
			t.Error("MarkGitHubMessageProcessedForRepository nil-pool succeeded")
		}
		if _, err := s.ListPendingGitHubMessages(ctx, 10); err == nil {
			t.Error("ListPendingGitHubMessages nil-pool succeeded")
		}
		if _, err := s.ListPendingGitHubMessagesForRepoScaleSet(ctx, "r", "ss", 10); err == nil {
			t.Error("ListPendingGitHubMessagesForRepoScaleSet nil-pool succeeded")
		}
		if _, err := s.ListCompletedGitHubJobIDsForRepoScaleSet(ctx, "r", "ss", []string{"1"}); err == nil {
			t.Error("ListCompletedGitHubJobIDsForRepoScaleSet nil-pool succeeded")
		}
		if err := s.RecordHILObservation(ctx, HILObservationInput{}); err == nil {
			t.Error("RecordHILObservation nil-pool succeeded")
		}
		if _, err := s.Observations(ctx, hilspec.Workload{}); err == nil {
			t.Error("Observations nil-pool succeeded")
		}
		if _, _, err := s.BoardHILObservations(ctx, actor, catalog.HILTask{}); err == nil {
			t.Error("BoardHILObservations nil-pool succeeded")
		}
		if _, err := s.LookupLocalRunReceipt(ctx, "p", id, strings.Repeat("a", 64)); err == nil {
			t.Error("LookupLocalRunReceipt nil-pool succeeded")
		}
		if _, err := s.IngestLocalRun(ctx, LocalRunInput{}); err == nil {
			t.Error("IngestLocalRun nil-pool succeeded")
		}
		if _, err := s.AttemptLogs(ctx, id, id, 0, 10); err == nil {
			t.Error("AttemptLogs nil-pool succeeded")
		}
	}

	var wg sync.WaitGroup
	for _, s := range []*Store{nil, {}} {
		for g := 0; g < 3; g++ {
			wg.Add(1)
			go func(st *Store) {
				defer wg.Done()
				checkGuards(st)
			}(s)
		}
	}
	wg.Wait()
}

func FuzzInvariantsAndArtifactsW33(f *testing.F) {
	f.Add("build", int64(1), int64(0), int64(64), "ok\nval", 0)
	f.Add("build", int64(0), int64(0), int64(0), "nul\x00byte", -1)
	f.Add("other", int64(2), int64(128), int64(protocol.MaxArtifactChunkBytes+1), string([]byte{0xff}), -5)

	f.Fuzz(func(t *testing.T, step string, seq, off, length int64, arg string, exitCode int) {
		okArgs := argumentsAJSONBColumnCanHold([]string{arg})
		if okArgs && (!utf8.ValidString(arg) || strings.ContainsRune(arg, 0)) {
			t.Fatalf("argumentsAJSONBColumnCanHold accepted invalid string %q", arg)
		}
		_ = exitCodesNameAChildThatRan(LocalRunInput{
			ChildExitCode: exitCode,
			Steps:         []LocalStepInput{{ExitCode: exitCode}},
		})
		chunk := protocol.ArtifactChunk{StepName: step, Sequence: seq, Offset: off, SHA256: strings.Repeat("a", 64)}
		art := heldArtifact{Exists: true, StepKey: "build", Chunks: 0, TotalBytes: 0}
		out, err := artifactChunkWrite(chunk, length, art, heldChunk{})
		if err == nil && (length < 1 || length > protocol.MaxArtifactChunkBytes || out == "") {
			t.Fatalf("artifactChunkWrite accepted invalid length=%d out=%q", length, out)
		}
	})
}
