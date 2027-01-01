// Package board implements the deterministic, hardware-free board lease state
// machine. Only the trusted server may call Apply: it must authenticate Actor,
// authorize the command against the board and generation, and verify neutral
// receipts against the board, lease generation, and approved fixture profile.
// A nonempty receipt string alone is not proof. The server must commit a
// returned snapshot and its events in one database transaction before acting.
package board

import (
	"errors"
	"math"
	"time"
)

// Class is a board waiter's priority. A larger value has higher priority.
type Class uint8

const (
	ClassAI Class = iota + 1
	ClassCI
	ClassHuman
)

// RestorePolicyHaltPreservedHuman is the reviewed inspect-in-place handoff
// policy permitted exclusively for ClassCI/ClassAI -> ClassHuman transitions.
// ClassHuman -> Ready handbacks always require full cryptographic neutralization.
const RestorePolicyHaltPreservedHuman = "halt_preserved_human"

// maxWaiters bounds the durable in-memory queue for one board.
const maxWaiters = 1024

// Phase is the board's durable grant and recovery state.
type Phase string

const (
	Ready            Phase = "ready"
	GrantPending     Phase = "grant_pending"
	Active           Phase = "active"
	YieldRequested   Phase = "yield_requested"
	Draining         Phase = "draining"
	RecoveryRequired Phase = "recovery_required"
	Recovering       Phase = "recovering"
	Quarantined      Phase = "quarantined"
)

// Code identifies a machine-readable board transition failure.
type Code string

const (
	InvalidArgument   Code = "invalid_argument"
	conflict          Code = "conflict"
	StaleGeneration   Code = "stale_generation"
	expired           Code = "expired"
	RecoveryNecessary Code = "recovery_required"
	Denied            Code = "denied"
	deadline          Code = "deadline"
)

// Error is returned for a rejected transition. Rejection is also emitted as
// an audit event, even when an expiry transition occurred first.
type Error struct {
	Code   Code
	Detail string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Detail }

// IsCode reports whether err is a board error with the requested code.
func IsCode(err error, code Code) bool {
	var boardErr *Error
	return errors.As(err, &boardErr) && boardErr.Code == code
}

// Waiter is a durable queue entry. ID and LeaseID are distinct caller-issued
// opaque IDs; exact duplicate requests are idempotent.
type Waiter struct {
	ID            string
	LeaseID       string
	Holder        string
	Class         Class
	Reason        string
	Duration      time.Duration
	Sequence      uint64
	QueuedAt      time.Time
	RestorePolicy string `json:",omitempty"`
}

// Lease is the sole pending or active grant for a board.
type Lease struct {
	ID                     string
	WaiterID               string
	Holder                 string
	Class                  Class
	Reason                 string
	Generation             uint64
	GrantedAt              time.Time
	ExpiresAt              time.Time
	RequestedDuration      time.Duration
	DeadlineVersion        uint64
	YieldRequestedAt       time.Time
	ContendedExtensionUsed time.Duration
	RestorePolicy          string `json:",omitempty"`

	// LastHeartbeatAt is when the holder last reported itself alive. Zero
	// means it has not reported since the grant, which the grant itself
	// already witnesses. It moves only forward, never lengthens or shortens
	// ExpiresAt, and is read by ObserveHolderLiveness; silence is evidence a
	// holder may have crashed, never authority withdrawn from it.
	LastHeartbeatAt time.Time

	// HandoffTarget is the handoff ETA the requester was shown when this
	// board was asked to yield, retained for as long as the request is
	// outstanding. It is a promise already made, not an estimate: a later
	// re-estimate over more history must not move the number a waiter was
	// given, and the sample recorded when the handoff ends is judged against
	// this. Zero means no ETA was shown, which is the honest answer for a
	// yield the state machine raised itself and for a task that declares no
	// handoff bounds.
	HandoffTarget time.Duration

	// HandoffCohort is the comparable history the shown target was estimated
	// over, retained alongside it for the same reason. The sample recorded
	// when this handoff ends must land in the bucket whose estimate the
	// requester was actually shown; a cohort re-derived at completion time
	// would file the measurement against whatever the board is doing by
	// then, which is how an estimate ends up judged by work it never
	// described. A zero cohort means none was recorded.
	HandoffCohort YieldCohort
}

// Snapshot is a copyable board state. The store must serialize updates by
// board ID and compare Version before committing a replacement.
type Snapshot struct {
	BoardID        string
	Phase          Phase
	Generation     uint64
	AgentHighWater uint64
	Version        uint64
	NextSequence   uint64
	Lease          *Lease
	Queue          []Waiter
}

// New creates an empty ready board state.
func New(boardID string) (Snapshot, error) {
	if boardID == "" {
		return Snapshot{}, &Error{InvalidArgument, "board ID is empty"}
	}
	return Snapshot{BoardID: boardID, Phase: Ready}, nil
}

// EventKind names an append-only audit/event record.
type EventKind string

const (
	WaitQueued           EventKind = "wait_queued"
	waitCancelled        EventKind = "wait_cancelled"
	grantCreated         EventKind = "grant_pending"
	grantAcknowledged    EventKind = "grant_acknowledged"
	yieldAsked           EventKind = "yield_requested"
	YieldCleared         EventKind = "yield_cleared"
	drainStarted         EventKind = "drain_started"
	LeaseReleased        EventKind = "lease_released"
	leaseExtended        EventKind = "lease_extended"
	LeaseExpired         EventKind = "lease_expired"
	RecoveryNeeded       EventKind = "recovery_required"
	RecoveryStarted      EventKind = "recovery_started"
	RecoveryFinished     EventKind = "recovery_finished"
	BoardQuarantined     EventKind = "quarantined"
	agentObserved        EventKind = "agent_generation_observed"
	generationReconciled EventKind = "generation_reconciled"
	actionDenied         EventKind = "action_denied"
)

// Event is emitted for every state-changing transition and denied command.
// Actor is the authenticated identity passed by the caller, not a request-body
// assertion; authorization remains the server's responsibility.
type Event struct {
	Kind       EventKind
	At         time.Time
	BoardID    string
	Actor      string
	WaiterID   string
	LeaseID    string
	Generation uint64
	Reason     string
}

// Command is a typed request to transition one board snapshot.
type Command interface{ boardCommand() }

// Enqueue adds a request to the priority/FIFO wait queue.
type Enqueue struct {
	Actor  string
	Waiter Waiter
}

func (Enqueue) boardCommand() {}

// CancelWaiter withdraws a queued request; authorization belongs to the server.
type CancelWaiter struct {
	Actor    string
	WaiterID string
}

func (CancelWaiter) boardCommand() {}

// AcknowledgeGrant confirms that the board agent durably installed Generation.
type AcknowledgeGrant struct {
	Actor               string
	LeaseID             string
	Generation          uint64
	InstalledGeneration uint64
}

func (AcknowledgeGrant) boardCommand() {}

// RequestYield asks the current holder to stop at its next safe checkpoint.
// The named queued waiter must outrank the holder.
type RequestYield struct {
	Actor    string
	WaiterID string

	// ShownTarget is the handoff ETA the requester was shown by PlanYield
	// before this command was issued. It is recorded on the lease so the
	// promise survives the request. Zero states that no ETA was shown.
	ShownTarget time.Duration

	// Cohort is the history ShownTarget was estimated over, recorded with
	// it so the sample this handoff leaves behind is filed against the same
	// comparable work. It is required whenever ShownTarget is nonzero: a
	// promise with no cohort behind it cannot be measured against anything.
	Cohort YieldCohort
}

func (RequestYield) boardCommand() {}

// BeginDrain records that the holder has reached a safe checkpoint and begun
// neutralization. It does not release the board.
type BeginDrain struct {
	Actor      string
	LeaseID    string
	Generation uint64
}

func (BeginDrain) boardCommand() {}

// Release ends a lease. The trusted server must verify NeutralReceipt against
// the current board, generation, and fixture profile before calling Apply. An
// empty receipt requires recovery; a merely nonempty string proves nothing.
type Release struct {
	Actor          string
	LeaseID        string
	Generation     uint64
	NeutralReceipt string
	RestorePolicy  string
}

func (Release) boardCommand() {}

// Extend moves a live lease deadline forward, subject to class and contention
// ceilings. The caller separately verifies extension authority and rationale.
type Extend struct {
	Actor      string
	LeaseID    string
	Generation uint64
	NewExpiry  time.Time
	Reason     string
}

func (Extend) boardCommand() {}

// Tick checks expiry and grants the next waiter only if the board is ready.
type Tick struct{ Actor string }

func (Tick) boardCommand() {}

// AgentUnavailable prevents further operations when the board-side agent's
// heartbeat or monotonic-clock continuity is lost.
type AgentUnavailable struct {
	Actor  string
	Reason string
}

func (AgentUnavailable) boardCommand() {}

// BeginRecovery starts an operator-approved recovery plan.
type BeginRecovery struct {
	Actor  string
	PlanID string
	Reason string
}

func (BeginRecovery) boardCommand() {}

// CompleteRecovery accepts a neutral receipt already authenticated and bound
// by the server to the board, generation, and approved fixture profile.
type CompleteRecovery struct {
	Actor          string
	NeutralReceipt string
	AgentHighWater uint64
}

func (CompleteRecovery) boardCommand() {}

// Quarantine immediately blocks grants and board activity pending recovery.
type Quarantine struct {
	Actor  string
	Reason string
}

func (Quarantine) boardCommand() {}

// ObserveAgentGeneration compares the agent's durable high-water mark with
// server state. A restored database behind the agent is quarantined.
type ObserveAgentGeneration struct {
	Actor     string
	HighWater uint64
}

func (ObserveAgentGeneration) boardCommand() {}

// Apply produces one deterministic state transition. This is a server-only
// API: the caller must authenticate Actor, authorize the requested board and
// generation, and verify any neutral receipt against an approved fixture
// profile before invoking it. It must commit the returned snapshot and all
// events atomically, including when err is non-nil: expiry and denial may both
// be recorded in that result. No hardware or I/O is performed here.
func Apply(before Snapshot, command Command, now time.Time) (Snapshot, []Event, error) {
	s := clone(before)
	if s.BoardID == "" || now.IsZero() || command == nil {
		return before, nil, &Error{InvalidArgument, "missing board, command, or time"}
	}
	if err := Validate(s); err != nil {
		return before, nil, err
	}
	events := make([]Event, 0, 3)
	changed := expire(&s, now, &events)
	afterExpiry := clone(s)
	expiryEvents := len(events)
	actor := commandActor(command)
	var err error
	switch c := command.(type) {
	case Enqueue:
		err = enqueue(&s, c, now, &events)
	case CancelWaiter:
		err = cancel(&s, c, now, &events)
	case AcknowledgeGrant:
		err = acknowledge(&s, c, now, &events)
	case RequestYield:
		err = requestYield(&s, c, now, &events)
	case BeginDrain:
		err = beginDrain(&s, c, now, &events)
	case Release:
		err = release(&s, c, now, &events)
	case Extend:
		err = extend(&s, c, now, &events)
	case HolderHeartbeat:
		var beat bool
		beat, err = holderHeartbeat(&s, c, now)
		changed = changed || beat
	case Tick:
		err = grantNext(&s, now, c.Actor, &events)
	case AgentUnavailable:
		err = agentUnavailable(&s, c, now, &events)
	case BeginRecovery:
		err = beginRecovery(&s, c, now, &events)
	case CompleteRecovery:
		err = completeRecovery(&s, c, now, &events)
	case Quarantine:
		err = quarantine(&s, c.Actor, c.Reason, now, &events)
	case ObserveAgentGeneration:
		err = observeGeneration(&s, c, now, &events)
	default:
		err = &Error{InvalidArgument, "unknown command"}
	}
	if err != nil {
		s = afterExpiry
		events = events[:expiryEvents]
		events = append(events, event(&s, actionDenied, now, actor, "", "", err.Error()))
	}
	if changed || len(events) > 0 {
		if s.Version == math.MaxUint64 {
			return before, nil, &Error{conflict, "snapshot version exhausted"}
		}
		s.Version++
	}
	return s, events, err
}

// Token is the generation-fenced capability a board agent must check before
// every new board step. The nonce is represented by the opaque lease ID.
type Token struct {
	BoardID    string
	LeaseID    string
	Generation uint64
}

// CanStartSegment checks server-side lease policy. The board agent must also
// check its durable high-water mark, locally seeded monotonic deadline, and
// its serialized hardware gate before starting a segment.
func CanStartSegment(s Snapshot, token Token, now time.Time, bound, recoveryMargin time.Duration) error {
	if bound <= 0 || recoveryMargin < 0 || now.IsZero() {
		return &Error{InvalidArgument, "invalid segment bound, margin, or time"}
	}
	if s.Lease == nil || s.Phase != Active {
		return &Error{RecoveryNecessary, "board is not active for a new segment"}
	}
	if token.BoardID != s.BoardID || token.LeaseID != s.Lease.ID || token.Generation != s.Lease.Generation {
		return &Error{StaleGeneration, "lease token does not match the active grant"}
	}
	if s.AgentHighWater != s.Lease.Generation {
		return &Error{RecoveryNecessary, "board agent has not installed the current generation"}
	}
	if !now.Before(s.Lease.ExpiresAt) {
		return &Error{expired, "lease has expired"}
	}
	if higherWaiting(s) {
		return &Error{Denied, "higher-priority waiter is queued"}
	}
	if bound > s.Lease.ExpiresAt.Sub(now)-recoveryMargin {
		return &Error{deadline, "insufficient lease time for segment and recovery"}
	}
	return nil
}

func clone(s Snapshot) Snapshot {
	if s.Lease != nil {
		copyLease := *s.Lease
		s.Lease = &copyLease
	}
	s.Queue = append([]Waiter(nil), s.Queue...)
	return s
}

func event(s *Snapshot, kind EventKind, at time.Time, actor, waiterID, leaseID, reason string) Event {
	return Event{Kind: kind, At: at, BoardID: s.BoardID, Actor: actor, WaiterID: waiterID, LeaseID: leaseID, Generation: s.Generation, Reason: reason}
}

func commandActor(command Command) string {
	switch c := command.(type) {
	case Enqueue:
		return c.Actor
	case CancelWaiter:
		return c.Actor
	case AcknowledgeGrant:
		return c.Actor
	case RequestYield:
		return c.Actor
	case BeginDrain:
		return c.Actor
	case Release:
		return c.Actor
	case Extend:
		return c.Actor
	case HolderHeartbeat:
		return c.Actor
	case Tick:
		return c.Actor
	case AgentUnavailable:
		return c.Actor
	case BeginRecovery:
		return c.Actor
	case CompleteRecovery:
		return c.Actor
	case Quarantine:
		return c.Actor
	case ObserveAgentGeneration:
		return c.Actor
	default:
		return ""
	}
}

func validClass(class Class) bool { return class == ClassAI || class == ClassCI || class == ClassHuman }

func classCeiling(class Class) time.Duration {
	switch class {
	case ClassAI:
		return time.Hour
	case ClassCI:
		return 2 * time.Hour
	case ClassHuman:
		return 8 * time.Hour
	default:
		return 0
	}
}
