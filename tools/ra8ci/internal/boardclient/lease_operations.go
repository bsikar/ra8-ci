// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardclient

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bsikar/ra8ci/internal/board"
	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/hilspec"
	"github.com/bsikar/ra8ci/internal/protocol"
	"github.com/bsikar/ra8ci/internal/source"
	"github.com/bsikar/ra8ci/internal/store"
)

func waitPoll(ctx context.Context, duration time.Duration) error {
	if duration <= 0 {
		duration = time.Second
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func waitConflict(ctx context.Context) error {
	return waitPoll(ctx, 50*time.Millisecond)
}

// Cancel removes a still-queued waiter using current snapshot versions. It
// cannot cancel a granted lease; that lease must be neutralized and released.
func (c *Client) Cancel(ctx context.Context, ticket Ticket) error {
	if !validBoardID(ticket.BoardID) || !store.ValidID(ticket.RequestID) || !store.ValidID(ticket.LeaseID) {
		return ErrInvalidRequest
	}
	for {
		snapshot, err := c.Status(ctx, ticket.BoardID)
		if err != nil {
			return err
		}
		if snapshot.Lease != nil && snapshot.Lease.ID == ticket.LeaseID && snapshot.Lease.WaiterID == ticket.RequestID {
			return ErrAlreadyGranted
		}
		if !visibleTicket(snapshot, ticket) {
			return nil
		}
		_, err = c.command(ctx, ticket.BoardID, "/waiters/"+url.PathEscape(ticket.RequestID)+"/cancel",
			struct {
				ExpectedVersion uint64 `json:"expected_version"`
			}{snapshot.Version})
		if err == nil {
			return nil
		}
		if !isConflict(err) {
			return err
		}
		if err := waitConflict(ctx); err != nil {
			return err
		}
	}
}

func sameLease(snapshot board.Snapshot, token LeaseToken) bool {
	return snapshot.Lease != nil && snapshot.Lease.ID == token.LeaseID &&
		snapshot.Lease.WaiterID == token.RequestID && snapshot.Lease.Generation == token.Generation
}

func (c *Client) leaseStatus(ctx context.Context, token LeaseToken) (board.Snapshot, error) {
	if !validLeaseToken(token) {
		return board.Snapshot{}, ErrInvalidRequest
	}
	snapshot, err := c.Status(ctx, token.BoardID)
	if err != nil {
		return board.Snapshot{}, err
	}
	if !sameLease(snapshot, token) {
		return board.Snapshot{}, ErrStaleLease
	}
	return snapshot, nil
}

// CanStartSegment is only a server-state check. The board agent must also
// check its durable generation and local monotonic deadline under its hardware
// mutex immediately before touching the fixture.
func (c *Client) CanStartSegment(ctx context.Context, token LeaseToken, bound, recoveryMargin time.Duration) error {
	snapshot, err := c.leaseStatus(ctx, token)
	if err != nil {
		return err
	}
	return board.CanStartSegment(snapshot, board.Token{BoardID: token.BoardID,
		LeaseID: token.LeaseID, Generation: token.Generation}, time.Now().UTC(), bound, recoveryMargin)
}

func validHILTimingAssignment(evidence *store.HILTimingEvidence, definition catalog.HILTask, taskDeadlineSeconds int) bool {
	if evidence == nil {
		return false
	}
	workload, decision := evidence.Workload, evidence.Decision
	if workload.ManifestPath != definition.ManifestPath || workload.BoardModel != definition.BoardModel ||
		workload.ProgramFamily != definition.ProgramFamily || workload.Mode != hilspec.Mode(definition.Mode) ||
		workload.FixtureRevision == "" || workload.ProfileSHA256 == "" || taskDeadlineSeconds < 1 ||
		decision.ValidityWindow <= 0 || decision.ValidityWindow%time.Second != 0 ||
		decision.ValidityWindow > time.Duration(taskDeadlineSeconds)*time.Second ||
		decision.FlashRestoreBound != time.Duration(definition.FlashRestoreSeconds)*time.Second ||
		decision.SafetyMaximum < decision.ValidityWindow || decision.SafetyMaximum > time.Hour ||
		decision.Samples < 0 || decision.Samples > 10000 || decision.RejectedRows < 0 || decision.RejectedRows > 10000 {
		return false
	}
	switch decision.Source {
	case "default", "hil.conf":
		return decision.Samples < 5
	case "observed", "observed-capped":
		return decision.Samples >= 5
	default:
		return false
	}
}

// ClaimNextHILAttempt asks the server to select one reviewed task under this
// exact lease. A nil result means the eligible queue is empty.
func (c *Client) ClaimNextHILAttempt(ctx context.Context, boardID, leaseID, host string,
	cores int, ramBytes int64, load float64, hostFacts json.RawMessage) (*store.BoardHILAssignment, error) {
	if !validBoardID(boardID) || !store.ValidID(leaseID) || host == "" || cores < 1 ||
		ramBytes < 1 || load < 0 || math.IsNaN(load) || math.IsInf(load, 0) {
		return nil, ErrInvalidRequest
	}
	var facts map[string]json.RawMessage
	if len(hostFacts) == 0 || json.Unmarshal(hostFacts, &facts) != nil || facts == nil {
		return nil, ErrInvalidRequest
	}
	var response struct {
		Assignment *store.BoardHILAssignment `json:"assignment"`
	}
	err := c.request(ctx, http.MethodPost, boardPath(boardID, "/hil-attempts/claim"), struct {
		LeaseID      string          `json:"lease_id"`
		Host         string          `json:"host"`
		HostCores    int             `json:"host_cores"`
		HostRAMBytes int64           `json:"host_ram_bytes"`
		HostLoad     float64         `json:"host_load"`
		HostFacts    json.RawMessage `json:"host_facts"`
	}{leaseID, host, cores, ramBytes, load, hostFacts}, &response)
	if err != nil {
		return nil, err
	}
	if response.Assignment == nil {
		return nil, nil
	}
	a := response.Assignment
	validDigest := func(value string) bool {
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == 32 && strings.ToLower(value) == value
	}
	if !store.ValidID(a.Attempt.ID) || !store.ValidID(a.Attempt.TaskID) ||
		a.Attempt.State != "running" || a.Task.Scope != "hil" || a.Task.BoardPolicy != "exclusive" ||
		a.Task.HIL == nil || a.Task.HIL.BoardID != boardID || !validHILTimingAssignment(a.HILTiming, *a.Task.HIL, a.Task.DeadlineSeconds) ||
		a.Task.ValidateArguments(a.Args) != nil || catalog.ValidateTask(a.Task) != nil ||
		!store.ValidID(a.RunID) || !protocol.ValidCommit(a.CommitSHA) ||
		!validDigest(a.SnapshotSHA256) || !validDigest(a.CatalogSHA256) || a.SourceAlgorithm != source.Algorithm {
		return nil, errors.New("HIL claim response is not a valid catalog-bound assignment")
	}
	return a, nil
}

// CompleteHILAttempt persists the board agent's terminal timing evidence
// against the exact lease generation and server-selected assignment.
func (c *Client) CompleteHILAttempt(ctx context.Context, token LeaseToken, assignment store.BoardHILAssignment,
	completion store.BoardHILCompletion) error {
	if !validBoardID(token.BoardID) || !store.ValidID(token.LeaseID) || token.Generation == 0 ||
		assignment.Attempt.ID != completion.AttemptID || !store.ValidID(completion.AttemptID) ||
		completion.LeaseID != token.LeaseID || completion.Generation != token.Generation ||
		assignment.Task.Scope != "hil" || assignment.Task.BoardPolicy != "exclusive" ||
		assignment.Task.HIL == nil || assignment.Task.HIL.BoardID != token.BoardID ||
		catalog.ValidateTask(assignment.Task) != nil {
		return ErrInvalidRequest
	}
	return c.request(ctx, http.MethodPost,
		boardPath(token.BoardID, "/hil-attempts/"+completion.AttemptID+"/complete"),
		struct {
			LeaseID          string          `json:"lease_id"`
			Generation       uint64          `json:"generation"`
			Result           string          `json:"result"`
			ChildExitCode    *int            `json:"child_exit_code,omitempty"`
			HitDeadline      bool            `json:"hit_deadline"`
			EvidenceComplete bool            `json:"evidence_complete"`
			Reason           string          `json:"reason,omitempty"`
			Steps            []store.HILStep `json:"steps"`
		}{completion.LeaseID, completion.Generation, completion.Result, completion.ChildExitCode,
			completion.HitDeadline, completion.EvidenceComplete, completion.Reason, completion.Steps}, nil)
}

// BeginSegment atomically orders a bounded hardware operation against board
// waiters using the server's per-board database lock and clock.
func (c *Client) BeginSegment(ctx context.Context, token LeaseToken, attemptID, key string, bound, recoveryMargin time.Duration) (store.BoardSegment, error) {
	if !store.ValidID(attemptID) || key == "" || bound <= 0 || bound%time.Millisecond != 0 || recoveryMargin < 0 || recoveryMargin%time.Millisecond != 0 {
		return store.BoardSegment{}, ErrInvalidRequest
	}
	snapshot, err := c.leaseStatus(ctx, token)
	if err != nil {
		return store.BoardSegment{}, err
	}
	var result store.BoardSegment
	err = c.request(ctx, http.MethodPost, boardPath(token.BoardID, "/segments/begin"), struct {
		ExpectedVersion   uint64 `json:"expected_version"`
		LeaseID           string `json:"lease_id"`
		Generation        uint64 `json:"generation"`
		AttemptID         string `json:"attempt_id"`
		Key               string `json:"key"`
		BoundMilliseconds int64  `json:"bound_milliseconds"`
		RecoveryMarginMS  int64  `json:"recovery_margin_ms"`
	}{snapshot.Version, token.LeaseID, token.Generation, attemptID, key, bound.Milliseconds(), recoveryMargin.Milliseconds()}, &result)
	if err != nil {
		return store.BoardSegment{}, err
	}
	// The identifier in this document is the one the agent unwinds with, on
	// a path that does no read of its own, so the document is held to the
	// ask before any of it leaves this call.
	if !segmentAnswersTheAsk(result, token, attemptID, key) {
		return store.BoardSegment{}, fmt.Errorf("%w: begun segment does not answer this request", ErrInvalidRequest)
	}
	return result, nil
}

// FinishSegment records a bounded operation's outcome using the same exact
// lease token used to begin it. It never grants authority to finish another
// actor's segment.
func (c *Client) FinishSegment(ctx context.Context, token LeaseToken, attemptID, segmentID, outcome string) error {
	if !validLeaseToken(token) || !store.ValidID(attemptID) || segmentID == "" ||
		(outcome != "completed" && outcome != "failed" && outcome != "yielded") {
		return ErrInvalidRequest
	}
	return c.request(ctx, http.MethodPost, boardPath(token.BoardID, "/segments/"+url.PathEscape(segmentID)+"/finish"), struct {
		LeaseID    string `json:"lease_id"`
		Generation uint64 `json:"generation"`
		AttemptID  string `json:"attempt_id"`
		Outcome    string `json:"outcome"`
	}{token.LeaseID, token.Generation, attemptID, outcome}, nil)
}

// Checkpoint cooperatively begins draining only after a yield request. It
// does not free the board; Free still requires a verified neutral receipt.
func (c *Client) Checkpoint(ctx context.Context, token LeaseToken) (board.Snapshot, error) {
	for {
		snapshot, err := c.leaseStatus(ctx, token)
		if err != nil {
			return board.Snapshot{}, err
		}
		if snapshot.Phase == board.Draining {
			return snapshot, nil
		}
		if snapshot.Phase != board.YieldRequested {
			return board.Snapshot{}, ErrNoYieldRequest
		}
		result, err := c.command(ctx, token.BoardID, "/checkpoint", struct {
			ExpectedVersion uint64 `json:"expected_version"`
			LeaseID         string `json:"lease_id"`
			Generation      uint64 `json:"generation"`
		}{snapshot.Version, token.LeaseID, token.Generation})
		if err == nil || !isConflict(err) {
			return result, err
		}
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, err
		}
	}
}

// HolderLiveness is what the server says about the holder after a beat: when
// it was last seen, when the next report is due, and whether the silence has
// already passed the grace. It is a report, never a verdict: a holder that is
// overdue still holds the board until its own expiry, so nothing here is a
// signal to stop working.
type HolderLiveness struct {
	Held       bool
	LeaseID    string
	Holder     string
	LastSeenAt time.Time
	Beat       bool
	Silence    time.Duration
	Interval   time.Duration

	// NextBeatBy is the only number a holder can act on: report before it
	// or start reading as overdue to anyone watching.
	NextBeatBy time.Time

	Overdue   bool
	ExpiresAt time.Time
	Explain   string
}

// livenessResponse is the wire form. Durations arrive as seconds and absent
// times as null, so they are decoded rather than mapped field for field.
type livenessResponse struct {
	Held            bool       `json:"held"`
	LeaseID         string     `json:"lease_id"`
	Holder          string     `json:"holder"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	Beat            bool       `json:"beat"`
	SilenceSeconds  float64    `json:"silence_seconds"`
	IntervalSeconds float64    `json:"interval_seconds"`
	NextBeatBy      *time.Time `json:"next_beat_by"`
	Overdue         bool       `json:"overdue"`
	ExpiresAt       *time.Time `json:"expires_at"`
	Explain         string     `json:"explain"`
}

type heartbeatResponse struct {
	Snapshot board.Snapshot   `json:"snapshot"`
	Events   []board.Event    `json:"events"`
	Liveness livenessResponse `json:"liveness"`
}

func (l livenessResponse) liveness() HolderLiveness {
	reported := HolderLiveness{
		Held: l.Held, LeaseID: l.LeaseID, Holder: l.Holder, Beat: l.Beat,
		Silence:  time.Duration(l.SilenceSeconds * float64(time.Second)),
		Interval: time.Duration(l.IntervalSeconds * float64(time.Second)),
		Overdue:  l.Overdue, Explain: l.Explain,
	}
	if l.LastSeenAt != nil {
		reported.LastSeenAt = *l.LastSeenAt
	}
	if l.NextBeatBy != nil {
		reported.NextBeatBy = *l.NextBeatBy
	}
	if l.ExpiresAt != nil {
		reported.ExpiresAt = *l.ExpiresAt
	}
	return reported
}

type livenessReadResponse struct {
	Snapshot board.Snapshot   `json:"snapshot"`
	Liveness livenessResponse `json:"liveness"`
}

// Liveness reads what the server says about whoever holds this board, without
// claiming to be them.
//
// A beat is a claim about who is alive and only the holder may make it, so an
// operator or a scheduler deciding whether a quiet board has crashed reads it
// here instead. Nothing it returns ends anything: an overdue holder still
// holds the board until its own expiry, and silence is answered by waiting for
// that expiry and then a reviewed recovery sequence.
func (c *Client) Liveness(ctx context.Context, boardID string) (board.Snapshot, HolderLiveness, error) {
	if !validBoardID(boardID) {
		return board.Snapshot{}, HolderLiveness{}, ErrInvalidRequest
	}
	var response livenessReadResponse
	if err := c.request(ctx, http.MethodGet, boardPath(boardID, "/liveness"), nil, &response); err != nil {
		return board.Snapshot{}, HolderLiveness{}, err
	}
	if response.Snapshot.BoardID != boardID || board.Validate(response.Snapshot) != nil {
		return board.Snapshot{}, HolderLiveness{}, fmt.Errorf("%w: invalid board snapshot", ErrInvalidRequest)
	}
	// A report about a lease this board does not record is not an answer
	// about this board, however healthy it looks.
	reported := response.Liveness.liveness()
	if reported.Held && (response.Snapshot.Lease == nil || response.Snapshot.Lease.ID != reported.LeaseID) {
		return board.Snapshot{}, HolderLiveness{}, fmt.Errorf("%w: liveness for another lease", ErrInvalidRequest)
	}
	return response.Snapshot, reported, nil
}

// Heartbeat reports that this holder is still alive and returns what the
// server now says about its liveness.
//
// It is not a deadline command in either direction. A beat cannot lengthen the
// lease, which is what Extend is for and what its reason and policy limit
// exist to hold; and being refused here never shortens one either, because a
// crashed holder is answered by waiting for expiry and then a reviewed
// recovery sequence. So a caller should report on the interval the server
// hands back and otherwise carry on with its work.
//
// A lease the server no longer agrees this caller holds is ErrStaleLease
// before anything is sent, so a superseded holder cannot keep a board looking
// alive by beating at it.
func (c *Client) Heartbeat(ctx context.Context, token LeaseToken) (board.Snapshot, HolderLiveness, error) {
	for {
		snapshot, err := c.leaseStatus(ctx, token)
		if err != nil {
			return board.Snapshot{}, HolderLiveness{}, err
		}
		var response heartbeatResponse
		err = c.request(ctx, http.MethodPost,
			boardPath(token.BoardID, "/leases/"+url.PathEscape(token.LeaseID)+"/heartbeat"),
			struct {
				ExpectedVersion uint64 `json:"expected_version"`
				Generation      uint64 `json:"generation"`
			}{snapshot.Version, token.Generation}, &response)
		if err == nil {
			if response.Snapshot.BoardID != token.BoardID || board.Validate(response.Snapshot) != nil {
				return board.Snapshot{}, HolderLiveness{}, fmt.Errorf("%w: invalid command result", ErrInvalidRequest)
			}
			// Both halves of the answer describe one board, and the
			// snapshot half is the one the caller carries away, so
			// both are held to the lease this beat was made under.
			reported := response.Liveness.liveness()
			if !beatAnswersThisLease(response.Snapshot, reported, token) {
				return board.Snapshot{}, HolderLiveness{}, fmt.Errorf("%w: beat answered about another lease", ErrInvalidRequest)
			}
			return response.Snapshot, reported, nil
		}
		if !isConflict(err) {
			return board.Snapshot{}, HolderLiveness{}, err
		}
		// Another transition landed between the read and the beat. The
		// version moved, not the holder, so read it again and report.
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, HolderLiveness{}, err
		}
	}
}

// StartRecovery hands a board that is waiting for human intervention the
// identifier of a reviewed recovery plan. Recovery is never started
// automatically: what puts a board back in service is a person approving a
// hardware sequence, so the plan is required and never defaulted, and the
// phase is checked here so an operator who names the wrong board is told what
// is wrong with it rather than reading a version conflict.
func (c *Client) StartRecovery(ctx context.Context, boardID, planID, why string) (board.Snapshot, error) {
	if boardID == "" || !store.ValidID(planID) || why == "" || len(why) > 500 || strings.TrimSpace(why) != why {
		return board.Snapshot{}, ErrInvalidRequest
	}
	for {
		snapshot, err := c.Status(ctx, boardID)
		if err != nil {
			return board.Snapshot{}, err
		}
		if snapshot.Phase != board.RecoveryRequired && snapshot.Phase != board.Quarantined {
			return board.Snapshot{}, ErrNoRecoveryPending
		}
		result, err := c.command(ctx, boardID, "/recovery/start", struct {
			ExpectedVersion uint64 `json:"expected_version"`
			PlanID          string `json:"plan_id"`
			Why             string `json:"why"`
		}{snapshot.Version, planID, why})
		if err == nil || !isConflict(err) {
			return result, err
		}
		// The board moved between the read and the start. That is the
		// board being busy, not the plan being wrong.
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, err
		}
	}
}

// Extend requests a later UTC expiry; class ceilings and contended extension
// limits remain server-side and cannot be bypassed by changing this client.
//
// An expiry the lease already reaches is refused here rather than sent: see
// extensionIsLater for why the freshly read snapshot, and not the caller's
// token, is what it is held against.
func (c *Client) Extend(ctx context.Context, token LeaseToken, expiry time.Time, why string) (board.Snapshot, error) {
	if expiry.IsZero() || why == "" || len(why) > 500 || strings.TrimSpace(why) != why {
		return board.Snapshot{}, ErrInvalidRequest
	}
	for {
		snapshot, err := c.leaseStatus(ctx, token)
		if err != nil {
			return board.Snapshot{}, err
		}
		if snapshot.Phase != board.Active && snapshot.Phase != board.YieldRequested && snapshot.Phase != board.Draining {
			return board.Snapshot{}, ErrStaleLease
		}
		if !extensionIsLater(snapshot, expiry) {
			return board.Snapshot{}, fmt.Errorf("%w: extension to %s is not later than the lease's expiry %s",
				ErrInvalidRequest, expiry.UTC().Format(time.RFC3339Nano), snapshot.Lease.ExpiresAt.UTC().Format(time.RFC3339Nano))
		}
		result, err := c.command(ctx, token.BoardID, "/leases/"+url.PathEscape(token.LeaseID)+"/extend", struct {
			ExpectedVersion uint64    `json:"expected_version"`
			Generation      uint64    `json:"generation"`
			NewExpiry       time.Time `json:"new_expiry"`
			Why             string    `json:"why"`
		}{snapshot.Version, token.Generation, expiry.UTC(), why})
		if err == nil || !isConflict(err) {
			return result, err
		}
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, err
		}
	}
}

// Free never assumes that a stopped task left safe hardware. It requests a
// one-use challenge, asks the board agent to neutralize and sign that exact
// challenge, then sends the opaque proof to the server for transactional
// verification. With no producer, no release request is sent.
func (c *Client) Free(ctx context.Context, token LeaseToken, producer NeutralReceiptProducer) (board.Snapshot, error) {
	if producer == nil {
		return board.Snapshot{}, ErrNeutralUnavailable
	}
	for {
		snapshot, err := c.leaseStatus(ctx, token)
		if err != nil {
			return board.Snapshot{}, err
		}
		if snapshot.Phase != board.Active && snapshot.Phase != board.YieldRequested && snapshot.Phase != board.Draining {
			return board.Snapshot{}, ErrStaleLease
		}
		var challenge store.NeutralChallenge
		err = c.request(ctx, http.MethodPost, boardPath(token.BoardID, "/neutral-challenge"), struct {
			ExpectedVersion uint64 `json:"expected_version"`
			Purpose         string `json:"purpose"`
		}{snapshot.Version, "release"}, &challenge)
		if isConflict(err) {
			if err := waitConflict(ctx); err != nil {
				return board.Snapshot{}, err
			}
			continue
		}
		if err != nil {
			return board.Snapshot{}, err
		}
		if !store.ValidID(challenge.ID) || challenge.BoardID != token.BoardID ||
			challenge.LeaseID != token.LeaseID || challenge.Generation != token.Generation ||
			challenge.SnapshotVersion != snapshot.Version || challenge.Purpose != "release" ||
			challenge.Nonce == "" || challenge.ProfileSHA256 == "" || challenge.FixtureRevision == "" ||
			!checkChallengeContext(challenge) || !time.Now().Before(challenge.ExpiresAt) {
			return board.Snapshot{}, ErrInvalidNeutralProof
		}
		receipt, err := producer.ProduceNeutralReceipt(ctx, challenge)
		if err != nil {
			return board.Snapshot{}, err
		}
		if len(receipt) == 0 || len(receipt) > 65536 {
			return board.Snapshot{}, ErrInvalidNeutralProof
		}
		result, err := c.command(ctx, token.BoardID, "/leases/"+url.PathEscape(token.LeaseID)+"/free", struct {
			ExpectedVersion uint64 `json:"expected_version"`
			Generation      uint64 `json:"generation"`
			ChallengeID     string `json:"challenge_id"`
			Receipt         []byte `json:"receipt"`
		}{snapshot.Version, token.Generation, challenge.ID, receipt})
		if err == nil || !isConflict(err) {
			return result, err
		}
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, err
		}
	}
}

// FinishRecovery ends a recovery in progress. Like Free, it never assumes the
// hardware is safe because the work stopped: it asks the server for a one-use
// challenge bound to this board and its approved fixture profile, has that
// exact challenge neutralized and signed, and submits the opaque proof. With
// no producer, no completion is sent.
func (c *Client) FinishRecovery(ctx context.Context, boardID string, producer NeutralReceiptProducer) (board.Snapshot, error) {
	if !validBoardID(boardID) {
		return board.Snapshot{}, ErrInvalidRequest
	}
	if producer == nil {
		return board.Snapshot{}, ErrNeutralUnavailable
	}
	for {
		snapshot, err := c.Status(ctx, boardID)
		if err != nil {
			return board.Snapshot{}, err
		}
		if snapshot.Phase != board.Recovering {
			return board.Snapshot{}, ErrNoRecoveryPending
		}
		var challenge store.NeutralChallenge
		err = c.request(ctx, http.MethodPost, boardPath(boardID, "/neutral-challenge"), struct {
			ExpectedVersion uint64 `json:"expected_version"`
			Purpose         string `json:"purpose"`
		}{snapshot.Version, "recovery"}, &challenge)
		if isConflict(err) {
			if err := waitConflict(ctx); err != nil {
				return board.Snapshot{}, err
			}
			continue
		}
		if err != nil {
			return board.Snapshot{}, err
		}
		if !store.ValidID(challenge.ID) || challenge.BoardID != boardID ||
			challenge.SnapshotVersion != snapshot.Version || challenge.Purpose != "recovery" ||
			challenge.Nonce == "" || challenge.ProfileSHA256 == "" || challenge.FixtureRevision == "" ||
			!checkChallengeContext(challenge) || !time.Now().Before(challenge.ExpiresAt) {
			return board.Snapshot{}, ErrInvalidNeutralProof
		}
		receipt, err := producer.ProduceNeutralReceipt(ctx, challenge)
		if err != nil {
			return board.Snapshot{}, err
		}
		if len(receipt) == 0 || len(receipt) > 65536 {
			return board.Snapshot{}, ErrInvalidNeutralProof
		}
		result, err := c.command(ctx, boardID, "/recovery/complete", struct {
			ExpectedVersion uint64 `json:"expected_version"`
			ChallengeID     string `json:"challenge_id"`
			Receipt         []byte `json:"receipt"`
		}{snapshot.Version, challenge.ID, receipt})
		if err == nil || !isConflict(err) {
			return result, err
		}
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, err
		}
	}
}

// HILObservations retrieves historical timings for the server-approved task
// and the board's current operator-approved fixture profile.
func (c *Client) HILObservations(ctx context.Context, boardID string,
	task catalog.Task) (hilspec.Workload, []hilspec.HistoricalObservation, error) {
	if !validBoardID(boardID) || task.Scope != "hil" || task.HIL == nil ||
		task.HIL.BoardID != boardID || catalog.ValidateTask(task) != nil {
		return hilspec.Workload{}, nil, ErrInvalidRequest
	}
	var response struct {
		TaskName string                          `json:"task_name"`
		Workload hilspec.Workload                `json:"workload"`
		Rows     []hilspec.HistoricalObservation `json:"observations"`
	}
	err := c.request(ctx, http.MethodPost, boardPath(boardID, "/hil-observations"),
		struct {
			TaskName string `json:"task_name"`
		}{task.Name}, &response)
	if err != nil {
		return hilspec.Workload{}, nil, err
	}
	profile, decodeErr := hex.DecodeString(response.Workload.ProfileSHA256)
	if response.TaskName != task.Name || len(response.Rows) > 10000 ||
		response.Workload.ManifestPath != task.HIL.ManifestPath ||
		response.Workload.BoardModel != task.HIL.BoardModel ||
		response.Workload.ProgramFamily != task.HIL.ProgramFamily ||
		response.Workload.Mode != hilspec.Mode(task.HIL.Mode) ||
		response.Workload.FixtureRevision == "" || len(profile) != 32 || strings.ToLower(response.Workload.ProfileSHA256) != response.Workload.ProfileSHA256 || decodeErr != nil {
		return hilspec.Workload{}, nil, errors.New("HIL history response does not match the catalog task")
	}
	for _, row := range response.Rows {
		workload := row.Workload
		profile, decodeErr := hex.DecodeString(workload.ProfileSHA256)
		if workload != response.Workload || len(profile) != 32 || strings.ToLower(workload.ProfileSHA256) != workload.ProfileSHA256 ||
			decodeErr != nil || row.Duration <= 0 || row.Duration > time.Hour {
			return hilspec.Workload{}, nil, errors.New("HIL history contains a row outside the requested workload")
		}
	}
	return response.Workload, response.Rows, nil
}
