// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestStoreBoardProjectionHeartbeatPeerYieldRaceW33(t *testing.T) {
	now := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)
	sha64 := strings.Repeat("c", 64)
	wID, _ := NewID()
	lID, _ := NewID()

	snap := board.Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          board.Active,
		Generation:     3,
		AgentHighWater: 2,
		Version:        5,
		NextSequence:   10,
		Lease: &board.Lease{
			ID:              lID,
			WaiterID:        wID,
			Holder:          "holder-1",
			Class:           board.ClassAI,
			Generation:      3,
			GrantedAt:       now.Add(-5 * time.Minute),
			ExpiresAt:       now.Add(5 * time.Minute),
			LastHeartbeatAt: now.Add(-1 * time.Minute),
		},
		Queue: []board.Waiter{{
			ID:      wID,
			LeaseID: lID,
			Holder:  "waiter-1",
			Class:   board.ClassHuman,
		}},
	}

	// classAllowed matrix.
	for _, tc := range []struct {
		actor BoardActor
		class board.Class
		want  bool
	}{
		{BoardActor{kind: "human", role: "board_human"}, board.ClassHuman, true},
		{BoardActor{kind: "human", role: "operator"}, board.ClassHuman, true},
		{BoardActor{kind: "human", role: "submitter"}, board.ClassHuman, false},
		{BoardActor{kind: "github_app", role: "submitter"}, board.ClassCI, true},
		{BoardActor{kind: "github_app", role: "operator"}, board.ClassCI, false},
		{BoardActor{kind: "agent", role: "submitter"}, board.ClassAI, true},
		{BoardActor{kind: "agent", role: "board_agent"}, board.ClassAI, false},
		{BoardActor{kind: "human", role: "operator"}, board.Class(99), false},
	} {
		if got := classAllowed(tc.actor, tc.class); got != tc.want {
			t.Errorf("classAllowed(%+v, %q) = %v, want %v", tc.actor, tc.class, got, tc.want)
		}
	}

	// authorizeAndBindCommand across every command variant (allowed & denied).
	humanActor := BoardActor{id: "waiter-1", kind: "human", role: "board_human", boardID: "ek-ra8d2"}
	holderActor := BoardActor{id: "holder-1", kind: "agent", role: "submitter", boardID: "ek-ra8d2"}
	opActor := BoardActor{id: "op-1", kind: "human", role: "operator", boardID: "ek-ra8d2"}
	agentActor := BoardActor{id: "ba-1", kind: "board_agent", role: "board_agent", boardID: "ek-ra8d2"}
	sysActor := BoardActor{id: "sys-1", kind: "system", role: "system", boardID: "ek-ra8d2"}
	wrongBoard := BoardActor{id: "op-1", kind: "human", role: "operator", boardID: "other-board"}

	if _, err := authorizeAndBindCommand(wrongBoard, snap, board.Tick{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong board = %v", err)
	}
	if _, err := authorizeAndBindCommand(opActor, snap, nil, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsupported command = %v", err)
	}

	enq := board.Enqueue{Waiter: board.Waiter{ID: wID, LeaseID: lID, Holder: "waiter-1", Class: board.ClassHuman}}
	if cmd, err := authorizeAndBindCommand(humanActor, snap, enq, ""); err != nil || cmd.(board.Enqueue).Actor != "waiter-1" {
		t.Fatalf("Enqueue allowed = (%+v, %v)", cmd, err)
	}
	if _, err := authorizeAndBindCommand(holderActor, snap, enq, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("Enqueue wrong holder = %v", err)
	}

	if cmd, err := authorizeAndBindCommand(humanActor, snap, board.CancelWaiter{WaiterID: wID}, ""); err != nil || cmd.(board.CancelWaiter).Actor != "waiter-1" {
		t.Fatalf("CancelWaiter owner = (%+v, %v)", cmd, err)
	}
	if cmd, err := authorizeAndBindCommand(opActor, snap, board.CancelWaiter{WaiterID: wID}, ""); err != nil || cmd.(board.CancelWaiter).Actor != "op-1" {
		t.Fatalf("CancelWaiter operator = (%+v, %v)", cmd, err)
	}
	if _, err := authorizeAndBindCommand(holderActor, snap, board.CancelWaiter{WaiterID: wID}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("CancelWaiter denied = %v", err)
	}

	if _, err := authorizeAndBindCommand(humanActor, snap, board.RequestYield{WaiterID: wID}, ""); err != nil {
		t.Fatalf("RequestYield owner = %v", err)
	}
	if _, err := authorizeAndBindCommand(holderActor, snap, board.RequestYield{WaiterID: wID}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("RequestYield denied = %v", err)
	}

	for _, leaseCmd := range []board.Command{
		board.BeginDrain{},
		board.Release{},
		board.Extend{},
		board.HolderHeartbeat{},
	} {
		bound, err := authorizeAndBindCommand(holderActor, snap, leaseCmd, "proof-1")
		if err != nil {
			t.Errorf("leaseCmd %T allowed failed: %v", leaseCmd, err)
		}
		if rel, ok := bound.(board.Release); ok && rel.NeutralReceipt != "proof-1" {
			t.Errorf("Release did not bind proof: %+v", rel)
		}
		if _, err := authorizeAndBindCommand(humanActor, snap, leaseCmd, "proof-1"); !errors.Is(err, ErrDenied) {
			t.Errorf("leaseCmd %T non-holder = %v", leaseCmd, err)
		}
	}

	if _, err := authorizeAndBindCommand(agentActor, snap, board.AcknowledgeGrant{}, ""); err != nil {
		t.Fatalf("AcknowledgeGrant board_agent = %v", err)
	}
	if _, err := authorizeAndBindCommand(opActor, snap, board.AcknowledgeGrant{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("AcknowledgeGrant non-agent = %v", err)
	}
	if _, err := authorizeAndBindCommand(agentActor, snap, board.ObserveAgentGeneration{}, ""); err != nil {
		t.Fatalf("ObserveAgentGeneration board_agent = %v", err)
	}
	if _, err := authorizeAndBindCommand(opActor, snap, board.ObserveAgentGeneration{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("ObserveAgentGeneration non-agent = %v", err)
	}
	if _, err := authorizeAndBindCommand(agentActor, snap, board.AgentUnavailable{}, ""); err != nil {
		t.Fatalf("AgentUnavailable board_agent = %v", err)
	}
	if _, err := authorizeAndBindCommand(sysActor, snap, board.AgentUnavailable{}, ""); err != nil {
		t.Fatalf("AgentUnavailable system = %v", err)
	}
	if _, err := authorizeAndBindCommand(opActor, snap, board.AgentUnavailable{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("AgentUnavailable operator = %v", err)
	}
	if _, err := authorizeAndBindCommand(opActor, snap, board.BeginRecovery{}, ""); err != nil {
		t.Fatalf("BeginRecovery operator = %v", err)
	}
	if _, err := authorizeAndBindCommand(sysActor, snap, board.BeginRecovery{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("BeginRecovery system = %v", err)
	}
	if bound, err := authorizeAndBindCommand(opActor, snap, board.CompleteRecovery{AgentHighWater: 999}, "rcpt"); err != nil {
		t.Fatalf("CompleteRecovery operator = %v", err)
	} else if cr := bound.(board.CompleteRecovery); cr.AgentHighWater != snap.AgentHighWater || cr.NeutralReceipt != "rcpt" {
		t.Fatalf("CompleteRecovery tampered high water: %+v", cr)
	}
	if _, err := authorizeAndBindCommand(agentActor, snap, board.CompleteRecovery{}, "rcpt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("CompleteRecovery non-operator = %v", err)
	}
	if _, err := authorizeAndBindCommand(opActor, snap, board.Quarantine{}, ""); err != nil {
		t.Fatalf("Quarantine operator = %v", err)
	}
	if _, err := authorizeAndBindCommand(sysActor, snap, board.Quarantine{}, ""); err != nil {
		t.Fatalf("Quarantine system = %v", err)
	}
	if _, err := authorizeAndBindCommand(humanActor, snap, board.Quarantine{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("Quarantine human = %v", err)
	}
	if _, err := authorizeAndBindCommand(sysActor, snap, board.Tick{}, ""); err != nil {
		t.Fatalf("Tick system = %v", err)
	}
	if _, err := authorizeAndBindCommand(opActor, snap, board.Tick{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("Tick operator = %v", err)
	}

	// nullTime, ceilSeconds, isSerializationFailure.
	if nullTime(time.Time{}) != nil || nullTime(now) != now {
		t.Fatal("nullTime unexpected result")
	}
	if ceilSeconds(1500*time.Millisecond) != 2 || ceilSeconds(time.Second) != 1 {
		t.Fatal("ceilSeconds unexpected result")
	}
	if isSerializationFailure(nil) || isSerializationFailure(errors.New("plain")) {
		t.Fatal("isSerializationFailure accepted non-pg error")
	}
	if !isSerializationFailure(fmt.Errorf("wrap: %w", &pgconn.PgError{Code: "40001"})) {
		t.Fatal("isSerializationFailure missed 40001")
	}
	if isSerializationFailure(&pgconn.PgError{Code: "23505"}) {
		t.Fatal("isSerializationFailure matched 23505")
	}

	// boardWriteFor & livenessOnly.
	afterEv := snap
	afterEv.Version = snap.Version + 1
	if w, err := boardWriteFor(snap, afterEv, board.Tick{}, []board.Event{{Kind: board.LeaseReleased}}); err != nil || w != writeTransition {
		t.Fatalf("boardWriteFor transition = (%v, %v)", w, err)
	}
	if _, err := boardWriteFor(snap, snap, board.Tick{}, []board.Event{{Kind: board.LeaseReleased}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("boardWriteFor event without advance = %v", err)
	}
	if w, err := boardWriteFor(snap, snap, board.Tick{}, nil); err != nil || w != writeNothing {
		t.Fatalf("boardWriteFor noop = (%v, %v)", w, err)
	}
	if _, err := boardWriteFor(snap, afterEv, board.Tick{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("boardWriteFor non-event-free advance = %v", err)
	}
	hbAfter := snap
	hbLease := *snap.Lease
	hbLease.LastHeartbeatAt = now
	hbAfter.Lease = &hbLease
	hbAfter.Version = snap.Version + 1
	if w, err := boardWriteFor(snap, hbAfter, board.HolderHeartbeat{}, nil); err != nil || w != writeLiveness {
		t.Fatalf("boardWriteFor liveness = (%v, %v)", w, err)
	}
	badHbNoBeat := hbAfter
	badLeaseNoBeat := *snap.Lease
	badHbNoBeat.Lease = &badLeaseNoBeat
	if _, err := boardWriteFor(snap, badHbNoBeat, board.HolderHeartbeat{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("boardWriteFor stale beat = %v", err)
	}
	badHbPhase := hbAfter
	badHbPhase.Phase = board.Draining
	if _, err := boardWriteFor(snap, badHbPhase, board.HolderHeartbeat{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("boardWriteFor phase change = %v", err)
	}
	badHbLeaseField := hbAfter
	badLeaseField := hbLease
	badLeaseField.ExpiresAt = now.Add(time.Hour)
	badHbLeaseField.Lease = &badLeaseField
	if _, err := boardWriteFor(snap, badHbLeaseField, board.HolderHeartbeat{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("boardWriteFor lease field change = %v", err)
	}
	noLeaseSnap := snap
	noLeaseSnap.Lease = nil
	noLeaseAfter := noLeaseSnap
	noLeaseAfter.Version++
	if _, err := boardWriteFor(noLeaseSnap, noLeaseAfter, board.HolderHeartbeat{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("boardWriteFor no lease = %v", err)
	}

	// checkedBoardPeer & usableBoardLeaf.
	leaf := &x509.Certificate{
		Raw:       []byte("leaf-cert-bytes-w33"),
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
	}
	goodTLS := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
	if err := checkedBoardPeer(goodTLS, "bsikar/ra8-firmware", "ek-ra8d2", now); err != nil {
		t.Fatalf("checkedBoardPeer valid = %v", err)
	}
	if err := checkedBoardPeer(goodTLS, "bsikar/ra8-firmware", "ek-ra8d2", leaf.NotBefore); err != nil {
		t.Fatalf("checkedBoardPeer at NotBefore = %v", err)
	}
	if err := checkedBoardPeer(goodTLS, "bsikar/ra8-firmware", "ek-ra8d2", leaf.NotAfter); !errors.Is(err, ErrDenied) {
		t.Fatalf("checkedBoardPeer at NotAfter = %v", err)
	}
	if err := checkedBoardPeer(nil, "bsikar/ra8-firmware", "ek-ra8d2", now); !errors.Is(err, ErrDenied) {
		t.Fatalf("checkedBoardPeer nil = %v", err)
	}
	if err := checkedBoardPeer(goodTLS, "", "ek-ra8d2", now); !errors.Is(err, ErrDenied) {
		t.Fatalf("checkedBoardPeer empty repo = %v", err)
	}
	if err := checkedBoardPeer(goodTLS, "bsikar/ra8-firmware", " ek-ra8d2 ", now); !errors.Is(err, ErrDenied) {
		t.Fatalf("checkedBoardPeer invalid board = %v", err)
	}

	// yieldWorkBudget: valid (with & without bounds) + every error path.
	validHIL := catalog.HILTask{
		BoardID:                    "ek-ra8d2",
		BoardModel:                 "ek-ra8d2",
		ManifestPath:               "examples/ek_ra8d2/blink/hil.conf",
		ProgramFamily:              "blink",
		Mode:                       string(hilspec.ModeUARTScrape),
		ObservationStep:            "hil",
		FlashRestoreSeconds:        15,
		HandoffSafeStepSeconds:     20,
		HandoffRestoreProbeSeconds: 10,
		Artifact:                   catalog.HILArtifact{FromTask: "build", Path: "build/fw.elf"},
	}
	hilJSON, _ := json.Marshal(struct {
		HIL *catalog.HILTask `json:"hil"`
	}{HIL: &validHIL})
	work := heldYieldWork{
		ApprovedRevision: "rev-1",
		SessionRevision:  "rev-1",
		TaskName:         "hil-smoke",
		CatalogDigest:    sha64,
		ImageSHA256:      sha64,
		HIL:              hilJSON,
	}
	cohort, bounds, err := yieldWorkBudget("ek-ra8d2", work)
	if err != nil || cohort.BoardID != "ek-ra8d2" || bounds.SafeStepBound != 20*time.Second {
		t.Fatalf("yieldWorkBudget valid = (%+v, %+v, %v)", cohort, bounds, err)
	}
	undeclaredHIL := validHIL
	undeclaredHIL.HandoffSafeStepSeconds = 0
	undeclaredHIL.HandoffRestoreProbeSeconds = 0
	undeclaredJSON, _ := json.Marshal(struct {
		HIL *catalog.HILTask `json:"hil"`
	}{HIL: &undeclaredHIL})
	workNoBounds := work
	workNoBounds.HIL = undeclaredJSON
	if _, b, err := yieldWorkBudget("ek-ra8d2", workNoBounds); err != nil || b != (board.DeclaredHandoffBounds{}) {
		t.Fatalf("yieldWorkBudget undeclared bounds = (%+v, %v)", b, err)
	}
	if _, _, err := yieldWorkBudget(" ek-ra8d2 ", work); !errors.Is(err, ErrInvalid) {
		t.Fatalf("yieldWorkBudget bad board = %v", err)
	}
	wNoRev := work
	wNoRev.ApprovedRevision = ""
	if _, _, err := yieldWorkBudget("ek-ra8d2", wNoRev); !errors.Is(err, ErrDenied) {
		t.Fatalf("yieldWorkBudget no approved rev = %v", err)
	}
	wDiffRev := work
	wDiffRev.SessionRevision = "rev-2"
	if _, _, err := yieldWorkBudget("ek-ra8d2", wDiffRev); !errors.Is(err, ErrDenied) {
		t.Fatalf("yieldWorkBudget mismatch rev = %v", err)
	}
	wBadJSON := work
	wBadJSON.HIL = []byte(`{}`)
	if _, _, err := yieldWorkBudget("ek-ra8d2", wBadJSON); !errors.Is(err, ErrConflict) {
		t.Fatalf("yieldWorkBudget missing hil = %v", err)
	}
	otherBoardHIL := validHIL
	otherBoardHIL.BoardID = "fpb-ra8e1"
	otherBoardJSON, _ := json.Marshal(struct {
		HIL *catalog.HILTask `json:"hil"`
	}{HIL: &otherBoardHIL})
	wOtherBoard := work
	wOtherBoard.HIL = otherBoardJSON
	if _, _, err := yieldWorkBudget("ek-ra8d2", wOtherBoard); !errors.Is(err, ErrConflict) {
		t.Fatalf("yieldWorkBudget wrong board = %v", err)
	}
	badMetaHIL := validHIL
	badMetaHIL.Artifact = catalog.HILArtifact{}
	badMetaJSON, _ := json.Marshal(struct {
		HIL *catalog.HILTask `json:"hil"`
	}{HIL: &badMetaHIL})
	wBadMeta := work
	wBadMeta.HIL = badMetaJSON
	if _, _, err := yieldWorkBudget("ek-ra8d2", wBadMeta); !errors.Is(err, ErrConflict) {
		t.Fatalf("yieldWorkBudget invalid HIL metadata = %v", err)
	}
	wBadCohort := work
	wBadCohort.TaskName = ""
	if _, _, err := yieldWorkBudget("ek-ra8d2", wBadCohort); !errors.Is(err, ErrConflict) {
		t.Fatalf("yieldWorkBudget invalid cohort = %v", err)
	}

	// yieldSampleRowFor: automatic priority yield skipped, measured release recorded, bad request refused.
	if _, ok, err := yieldSampleRowFor(snap, []board.Event{{Kind: board.LeaseReleased, LeaseID: lID, At: now}}); err != nil || ok {
		t.Fatalf("yieldSampleRowFor auto-yield = (%v, %v)", ok, err)
	}
	yieldSnap := snap
	yLease := *snap.Lease
	yLease.YieldRequestedAt = now.Add(-15 * time.Second)
	yLease.HandoffTarget = 30 * time.Second
	yLease.HandoffCohort = cohort
	yieldSnap.Lease = &yLease
	yieldSnap.Phase = board.Draining
	row, ok, err := yieldSampleRowFor(yieldSnap, []board.Event{{Kind: board.LeaseReleased, LeaseID: lID, WaiterID: wID, At: now}})
	if err != nil || !ok || row.BoardID != "ek-ra8d2" || row.ShownTarget != 30*time.Second {
		t.Fatalf("yieldSampleRowFor measured = (%+v, %v, %v)", row, ok, err)
	}
	if _, ok, err := yieldSampleRowFor(yieldSnap, nil); err != nil || ok {
		t.Fatalf("yieldSampleRowFor no events = (%v, %v)", ok, err)
	}
	futureYieldSnap := yieldSnap
	futureLease := yLease
	futureLease.YieldRequestedAt = now.Add(board.MaxClockOffset + time.Minute)
	futureYieldSnap.Lease = &futureLease
	if _, _, err := yieldSampleRowFor(futureYieldSnap, []board.Event{{Kind: board.LeaseReleased, LeaseID: lID, WaiterID: wID, At: now}}); err == nil {
		t.Fatal("yieldSampleRowFor future measured request succeeded")
	}
	if _, _, err := yieldSampleRowFor(futureYieldSnap, []board.Event{{Kind: board.LeaseExpired, LeaseID: lID, WaiterID: wID, At: now}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("yieldSampleRowFor future censored request = %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if _, aerr := authorizeAndBindCommand(opActor, snap, board.Quarantine{}, ""); aerr != nil {
					t.Errorf("g=%d i=%d: authorize err=%v", id, i, aerr)
					return
				}
				if cerr := checkedBoardPeer(goodTLS, "bsikar/ra8-firmware", "ek-ra8d2", now); cerr != nil {
					t.Errorf("g=%d i=%d: checkedBoardPeer err=%v", id, i, cerr)
					return
				}
				if _, _, yerr := yieldWorkBudget("ek-ra8d2", work); yerr != nil {
					t.Errorf("g=%d i=%d: yieldWorkBudget err=%v", id, i, yerr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzBoardAuthorizeAndPeerW33(f *testing.F) {
	f.Add("human", "operator", "ek-ra8d2", "bsikar/ra8-firmware", int64(0))
	f.Add("agent", "submitter", "ek-ra8d2", "bsikar/ra8-firmware", int64(-3600))
	f.Add("board_agent", "board_agent", "bad board", "", int64(7200))

	f.Fuzz(func(t *testing.T, kind, role, boardID, repo string, skewSec int64) {
		if skewSec < -1_000_000 || skewSec > 1_000_000 {
			skewSec = 0
		}
		now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
		actor := BoardActor{id: "actor-1", kind: kind, role: role, boardID: boardID}
		snap := board.Snapshot{BoardID: "ek-ra8d2", Phase: board.Ready}
		_, _ = authorizeAndBindCommand(actor, snap, board.Tick{}, "")
		_, _ = authorizeAndBindCommand(actor, snap, board.Quarantine{}, "")
		_ = classAllowed(actor, board.ClassHuman)
		_ = classAllowed(actor, board.ClassCI)
		_ = classAllowed(actor, board.ClassAI)

		leaf := &x509.Certificate{
			Raw:       []byte("fuzz-leaf"),
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(time.Hour),
		}
		peer := &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains:   [][]*x509.Certificate{{leaf}},
		}
		err := checkedBoardPeer(peer, repo, boardID, now.Add(time.Duration(skewSec)*time.Second))
		if err == nil && (repo == "" || !validBoardID(boardID)) {
			t.Fatalf("checkedBoardPeer accepted invalid repo=%q boardID=%q", repo, boardID)
		}
	})
}
