// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package board

import (
	"fmt"
	"math"
	"time"
)

func enqueue(s *Snapshot, c Enqueue, now time.Time, events *[]Event) error {
	w := c.Waiter
	if c.Actor == "" || w.ID == "" || w.LeaseID == "" || w.Holder == "" || w.Reason == "" || !validClass(w.Class) || !validWaiterRestorePolicy(w.Class, w.RestorePolicy) || w.Duration <= 0 || w.Duration > classCeiling(w.Class) {
		return &Error{InvalidArgument, "invalid board request"}
	}
	if s.Lease != nil && (w.ID == s.Lease.WaiterID || w.LeaseID == s.Lease.ID) {
		if sameLeaseRequest(*s.Lease, w) {
			return nil
		}
		return &Error{conflict, "request or lease ID belongs to current grant"}
	}
	for _, existing := range s.Queue {
		if existing.ID == w.ID {
			if sameWaiter(existing, w) {
				return nil
			}
			return &Error{conflict, "request ID collision"}
		}
		if existing.LeaseID == w.LeaseID {
			return &Error{conflict, "lease ID collision"}
		}
	}
	if len(s.Queue) >= maxWaiters {
		return &Error{Denied, "board wait queue is full"}
	}
	if s.NextSequence == math.MaxUint64 {
		return &Error{conflict, "queue sequence exhausted"}
	}
	s.NextSequence++
	w.Sequence = s.NextSequence
	w.QueuedAt = now
	s.Queue = append(s.Queue, w)
	*events = append(*events, event(s, WaitQueued, now, c.Actor, w.ID, w.LeaseID, w.Reason))
	if s.Phase == Active && s.Lease != nil && w.Class > s.Lease.Class {
		s.Phase = YieldRequested
		s.Lease.YieldRequestedAt = now
		*events = append(*events, event(s, yieldAsked, now, c.Actor, w.ID, s.Lease.ID, "higher-priority waiter"))
	}
	return grantNext(s, now, c.Actor, events)
}

func sameWaiter(a, b Waiter) bool {
	return a.ID == b.ID && a.LeaseID == b.LeaseID && a.Holder == b.Holder && a.Class == b.Class && a.Reason == b.Reason && a.Duration == b.Duration && a.RestorePolicy == b.RestorePolicy
}

func sameLeaseRequest(lease Lease, w Waiter) bool {
	return lease.WaiterID == w.ID && lease.ID == w.LeaseID && lease.Holder == w.Holder && lease.Class == w.Class && lease.Reason == w.Reason && lease.RequestedDuration == w.Duration && lease.RestorePolicy == w.RestorePolicy
}

func validWaiterRestorePolicy(class Class, policy string) bool {
	switch policy {
	case "":
		return true
	case RestorePolicyHaltPreservedHuman:
		return class == ClassHuman
	default:
		return false
	}
}

// NextWaiter returns the waiter that grantNext would select next (highest
// priority, then earliest arrival sequence).
func NextWaiter(queue []Waiter) (Waiter, bool) {
	if len(queue) == 0 {
		return Waiter{}, false
	}
	best := 0
	for i := 1; i < len(queue); i++ {
		if queue[i].Class > queue[best].Class || (queue[i].Class == queue[best].Class && queue[i].Sequence < queue[best].Sequence) {
			best = i
		}
	}
	return queue[best], true
}

// HaltPreservedHandoffEligible reports whether releasing the current lease is
// eligible for the reviewed halt_preserved_human inspect-in-place handoff.
// Only ClassCI/ClassAI -> ClassHuman(halt_preserved_human) transitions qualify;
// ClassHuman -> Ready handbacks are NEVER eligible.
func HaltPreservedHandoffEligible(s Snapshot) bool {
	if s.Lease == nil {
		return false
	}
	if s.Phase != Active && s.Phase != YieldRequested && s.Phase != Draining {
		return false
	}
	if s.Lease.Class != ClassCI && s.Lease.Class != ClassAI {
		return false
	}
	next, ok := NextWaiter(s.Queue)
	return ok && next.Class == ClassHuman && next.RestorePolicy == RestorePolicyHaltPreservedHuman
}

func cancel(s *Snapshot, c CancelWaiter, now time.Time, events *[]Event) error {
	if c.Actor == "" || c.WaiterID == "" {
		return &Error{InvalidArgument, "missing actor or waiter ID"}
	}
	for i, w := range s.Queue {
		if w.ID == c.WaiterID {
			s.Queue = append(s.Queue[:i], s.Queue[i+1:]...)
			*events = append(*events, event(s, waitCancelled, now, c.Actor, w.ID, w.LeaseID, "withdrawn"))
			if s.Phase == YieldRequested && !higherWaiting(*s) {
				s.Phase = Active
				s.Lease.YieldRequestedAt = time.Time{}
				s.Lease.HandoffTarget = 0
				s.Lease.HandoffCohort = YieldCohort{}
				*events = append(*events, event(s, YieldCleared, now, c.Actor, w.ID, s.Lease.ID, "no higher-priority waiter remains"))
			}
			return nil
		}
	}
	return &Error{conflict, "waiter is not queued"}
}

func acknowledge(s *Snapshot, c AcknowledgeGrant, now time.Time, events *[]Event) error {
	if c.Actor == "" {
		return &Error{InvalidArgument, "missing board-agent identity"}
	}
	if err := current(s, c.LeaseID, c.Generation, now); err != nil {
		return err
	}
	if (s.Phase == Active || s.Phase == YieldRequested || s.Phase == Draining) && c.InstalledGeneration == c.Generation && s.AgentHighWater == c.Generation {
		return nil
	}
	if s.Phase != GrantPending {
		return &Error{conflict, "grant is not pending"}
	}
	if c.InstalledGeneration > s.Generation {
		s.AgentHighWater = c.InstalledGeneration
		return quarantine(s, c.Actor, "agent generation exceeds database generation", now, events)
	}
	if c.InstalledGeneration != c.Generation {
		return &Error{StaleGeneration, "agent did not persist current generation"}
	}
	s.AgentHighWater = c.InstalledGeneration
	s.Phase = Active
	*events = append(*events, event(s, grantAcknowledged, now, c.Actor, s.Lease.WaiterID, s.Lease.ID, "agent installed generation"))
	if higherWaiting(*s) {
		s.Phase = YieldRequested
		s.Lease.YieldRequestedAt = now
		*events = append(*events, event(s, yieldAsked, now, c.Actor, "", s.Lease.ID, "higher-priority waiter"))
	}
	return nil
}

// admitYield is the sole admission rule for asking a board to yield: there is
// a holder that can still be asked, and the named waiter is queued and
// outranks it. PlanYield shares it with requestYield on purpose, so a plan can
// never quote an ETA for a yield Apply would refuse.
func admitYield(s Snapshot, waiterID string) error {
	if waiterID == "" {
		return &Error{InvalidArgument, "missing actor or waiter ID"}
	}
	if s.Lease == nil || (s.Phase != Active && s.Phase != YieldRequested && s.Phase != Draining) {
		return &Error{conflict, "no active holder to ask"}
	}
	for _, w := range s.Queue {
		if w.ID == waiterID && w.Class > s.Lease.Class {
			return nil
		}
	}
	return &Error{Denied, "named waiter does not outrank holder"}
}

func requestYield(s *Snapshot, c RequestYield, now time.Time, events *[]Event) error {
	if c.Actor == "" {
		return &Error{InvalidArgument, "missing actor or waiter ID"}
	}
	if c.ShownTarget < 0 || c.ShownTarget > MaxHandoffBound {
		return &Error{InvalidArgument, "shown handoff target is out of range"}
	}
	// A target and its cohort travel together or not at all. A number with
	// no comparable history named behind it is unfalsifiable: nothing can
	// later say which work it described, so nothing can say it was missed.
	if c.Cohort != (YieldCohort{}) {
		if err := ValidateYieldCohort(c.Cohort); err != nil {
			return err
		}
		// PlanYield asks this before quoting the ETA. Ask it again here,
		// on the path that actually records the cohort on the lease: a
		// plan is advisory, and this command can be issued without one.
		if err := checkCohortNamesBoard(c.Cohort, s.BoardID); err != nil {
			return err
		}
	} else if c.ShownTarget > 0 {
		return &Error{InvalidArgument, "shown handoff target has no cohort behind it"}
	}
	if err := admitYield(*s, c.WaiterID); err != nil {
		return err
	}
	if s.Phase == Active {
		s.Phase = YieldRequested
		s.Lease.YieldRequestedAt = now
		// Only the transition records the target. A repeat request against a
		// board already asked is a no-op here, and it must stay one: the
		// first requester's ETA is the promise, and letting a later caller
		// overwrite it is how a deadline slides without anyone deciding to
		// move it.
		s.Lease.HandoffTarget = c.ShownTarget
		s.Lease.HandoffCohort = c.Cohort
		*events = append(*events, event(s, yieldAsked, now, c.Actor, c.WaiterID, s.Lease.ID, "higher-priority waiter"))
	} else {
		// The board was already asked, so nothing is asked again here.
		// The promise the requester was shown is still written down when
		// the lease is carrying none, which is the case a yield this
		// state machine raised itself leaves behind.
		adoptShownPromise(s.Lease, c.ShownTarget, c.Cohort)
	}
	return nil
}

func beginDrain(s *Snapshot, c BeginDrain, now time.Time, events *[]Event) error {
	if c.Actor == "" {
		return &Error{InvalidArgument, "missing holder identity"}
	}
	if err := current(s, c.LeaseID, c.Generation, now); err != nil {
		return err
	}
	if s.Phase != YieldRequested {
		return &Error{conflict, "yield was not requested"}
	}
	s.Phase = Draining
	*events = append(*events, event(s, drainStarted, now, c.Actor, s.Lease.WaiterID, s.Lease.ID, "safe checkpoint reached"))
	return nil
}

func release(s *Snapshot, c Release, now time.Time, events *[]Event) error {
	if c.Actor == "" {
		return &Error{InvalidArgument, "missing holder identity"}
	}
	if err := current(s, c.LeaseID, c.Generation, now); err != nil {
		return err
	}
	if s.Phase != Active && s.Phase != YieldRequested && s.Phase != Draining {
		return &Error{conflict, "lease is not active"}
	}
	if c.RestorePolicy != "" && c.RestorePolicy != RestorePolicyHaltPreservedHuman {
		return &Error{InvalidArgument, "unsupported release restore policy"}
	}
	if c.RestorePolicy == RestorePolicyHaltPreservedHuman && !HaltPreservedHandoffEligible(*s) {
		return &Error{Denied, "halt_preserved_human release is only permitted for CI/AI to human_inspect handoffs"}
	}
	if c.NeutralReceipt == "" {
		s.Phase = RecoveryRequired
		*events = append(*events, event(s, RecoveryNeeded, now, c.Actor, s.Lease.WaiterID, s.Lease.ID, "release lacked neutral receipt"))
		return nil
	}
	old := s.Lease
	s.Lease = nil
	s.Phase = Ready
	*events = append(*events, event(s, LeaseReleased, now, c.Actor, old.WaiterID, old.ID, c.NeutralReceipt))
	return grantNext(s, now, c.Actor, events)
}

func extend(s *Snapshot, c Extend, now time.Time, events *[]Event) error {
	if c.Actor == "" {
		return &Error{InvalidArgument, "missing holder identity"}
	}
	if err := current(s, c.LeaseID, c.Generation, now); err != nil {
		return err
	}
	if s.Phase != Active && s.Phase != YieldRequested && s.Phase != Draining {
		return &Error{conflict, "lease is not active"}
	}
	if c.Reason == "" || c.NewExpiry.IsZero() || !c.NewExpiry.After(s.Lease.ExpiresAt) {
		return &Error{InvalidArgument, "extension needs reason and later expiry"}
	}
	if c.NewExpiry.After(s.Lease.GrantedAt.Add(classCeiling(s.Lease.Class))) {
		return &Error{Denied, "class lifetime ceiling exceeded"}
	}
	additional := c.NewExpiry.Sub(s.Lease.ExpiresAt)
	if higherWaiting(*s) || sameClassHumanWaiting(*s) {
		if additional > 10*time.Minute-s.Lease.ContendedExtensionUsed {
			return &Error{Denied, "contended safe-wrap-up extension exceeds ten minutes"}
		}
		s.Lease.ContendedExtensionUsed += additional
	}
	if s.Lease.DeadlineVersion == math.MaxUint64 {
		return &Error{conflict, "deadline version exhausted"}
	}
	s.Lease.ExpiresAt = c.NewExpiry
	s.Lease.DeadlineVersion++
	*events = append(*events, event(s, leaseExtended, now, c.Actor, s.Lease.WaiterID, s.Lease.ID, c.Reason))
	return nil
}

func agentUnavailable(s *Snapshot, c AgentUnavailable, now time.Time, events *[]Event) error {
	if c.Actor == "" || c.Reason == "" {
		return &Error{InvalidArgument, "missing actor or reason"}
	}
	if s.Phase == Recovering {
		return quarantine(s, c.Actor, "agent unavailable during recovery: "+c.Reason, now, events)
	}
	if s.Phase == Quarantined || s.Phase == RecoveryRequired {
		return nil
	}
	s.Phase = RecoveryRequired
	*events = append(*events, event(s, RecoveryNeeded, now, c.Actor, "", leaseID(s), c.Reason))
	return nil
}

func beginRecovery(s *Snapshot, c BeginRecovery, now time.Time, events *[]Event) error {
	if c.Actor == "" || c.PlanID == "" || c.Reason == "" {
		return &Error{InvalidArgument, "recovery requires actor, plan, and reason"}
	}
	if s.Phase != RecoveryRequired && s.Phase != Quarantined {
		return &Error{conflict, "board is not awaiting recovery"}
	}
	s.Phase = Recovering
	*events = append(*events, event(s, RecoveryStarted, now, c.Actor, "", leaseID(s), c.PlanID+": "+c.Reason))
	return nil
}

func completeRecovery(s *Snapshot, c CompleteRecovery, now time.Time, events *[]Event) error {
	if c.Actor == "" || c.NeutralReceipt == "" {
		return &Error{InvalidArgument, "recovery requires actor and neutral receipt"}
	}
	if s.Phase != Recovering {
		return &Error{conflict, "recovery is not in progress"}
	}
	if c.AgentHighWater < s.AgentHighWater {
		return quarantine(s, c.Actor, "agent high-water regressed during recovery", now, events)
	}
	if c.AgentHighWater > s.Generation {
		s.Generation = c.AgentHighWater
		*events = append(*events, event(s, generationReconciled, now, c.Actor, "", leaseID(s), "operator recovery advanced server generation"))
	}
	s.AgentHighWater = c.AgentHighWater
	s.Lease = nil
	s.Phase = Ready
	*events = append(*events, event(s, RecoveryFinished, now, c.Actor, "", "", c.NeutralReceipt))
	return grantNext(s, now, c.Actor, events)
}

func quarantine(s *Snapshot, actor, reason string, now time.Time, events *[]Event) error {
	if actor == "" || reason == "" {
		return &Error{InvalidArgument, "quarantine requires actor and reason"}
	}
	if s.Phase == Quarantined {
		return nil
	}
	s.Phase = Quarantined
	*events = append(*events, event(s, BoardQuarantined, now, actor, "", leaseID(s), reason))
	return nil
}

func observeGeneration(s *Snapshot, c ObserveAgentGeneration, now time.Time, events *[]Event) error {
	if c.Actor == "" {
		return &Error{InvalidArgument, "missing agent identity"}
	}
	if c.HighWater > s.Generation || c.HighWater < s.AgentHighWater {
		if c.HighWater > s.AgentHighWater {
			s.AgentHighWater = c.HighWater
		}
		return quarantine(s, c.Actor, "agent high-water contradicts database", now, events)
	}
	if c.HighWater != s.AgentHighWater {
		s.AgentHighWater = c.HighWater
		*events = append(*events, event(s, agentObserved, now, c.Actor, "", leaseID(s), "high-water advanced"))
	}
	return nil
}

func expire(s *Snapshot, now time.Time, events *[]Event) bool {
	if s.Lease == nil || now.Before(s.Lease.ExpiresAt) {
		return false
	}
	switch s.Phase {
	case GrantPending, Active, YieldRequested, Draining:
		s.Phase = RecoveryRequired
		*events = append(*events, event(s, LeaseExpired, now, "server", s.Lease.WaiterID, s.Lease.ID, "deadline reached"))
		return true
	default:
		return false
	}
}

func grantNext(s *Snapshot, now time.Time, actor string, events *[]Event) error {
	if s.Phase != Ready || s.Lease != nil || len(s.Queue) == 0 {
		return nil
	}
	if s.AgentHighWater > s.Generation {
		return &Error{RecoveryNecessary, "agent generation exceeds database"}
	}
	if s.Generation == math.MaxUint64 {
		return &Error{conflict, "lease generation exhausted"}
	}
	best := 0
	for i := 1; i < len(s.Queue); i++ {
		if s.Queue[i].Class > s.Queue[best].Class || (s.Queue[i].Class == s.Queue[best].Class && s.Queue[i].Sequence < s.Queue[best].Sequence) {
			best = i
		}
	}
	w := s.Queue[best]
	s.Queue = append(s.Queue[:best], s.Queue[best+1:]...)
	s.Generation++
	s.Lease = &Lease{ID: w.LeaseID, WaiterID: w.ID, Holder: w.Holder, Class: w.Class, Reason: w.Reason, Generation: s.Generation, GrantedAt: now, ExpiresAt: now.Add(w.Duration), RequestedDuration: w.Duration, DeadlineVersion: 1, RestorePolicy: w.RestorePolicy}
	s.Phase = GrantPending
	*events = append(*events, event(s, grantCreated, now, actor, w.ID, w.LeaseID, w.Reason))
	return nil
}

func current(s *Snapshot, leaseID string, generation uint64, now time.Time) error {
	if s.Lease == nil || leaseID == "" || generation == 0 {
		return &Error{StaleGeneration, "no matching grant"}
	}
	if leaseID != s.Lease.ID || generation != s.Lease.Generation {
		return &Error{StaleGeneration, "lease token is stale"}
	}
	if !now.Before(s.Lease.ExpiresAt) {
		return &Error{expired, "lease has expired"}
	}
	return nil
}

func higherWaiting(s Snapshot) bool {
	if s.Lease == nil {
		return false
	}
	for _, w := range s.Queue {
		if w.Class > s.Lease.Class {
			return true
		}
	}
	return false
}

func sameClassHumanWaiting(s Snapshot) bool {
	if s.Lease == nil || s.Lease.Class != ClassHuman {
		return false
	}
	for _, w := range s.Queue {
		if w.Class == ClassHuman {
			return true
		}
	}
	return false
}

func leaseID(s *Snapshot) string {
	if s.Lease == nil {
		return ""
	}
	return s.Lease.ID
}

// MaxClockOffset is the largest acceptable measured worst-case UTC offset.
const MaxClockOffset = 2 * time.Second

// clockSafetyMargin is subtracted in addition to the measured offset.
const clockSafetyMargin = 2 * time.Second

// DeadlineFence is an in-process monotonic deadline for one installed grant.
// It is not durable: a process restart must obtain a fresh authenticated grant
// and clock measurement, and cannot restore authority from wall time alone.
type DeadlineFence struct {
	Generation uint64
	Version    uint64
	Until      time.Time
}

// SeedDeadline converts a server UTC expiry to a conservative local monotonic
// deadline at receipt. localNow must come from time.Now on the agent and retain
// its monotonic component; its UTC offset bound must have been measured.
func SeedDeadline(generation, version uint64, expiryUTC, localNow time.Time, offsetBound time.Duration) (DeadlineFence, error) {
	until, err := calculateDeadline(expiryUTC, localNow, offsetBound)
	if err != nil {
		return DeadlineFence{}, err
	}
	if generation == 0 || version == 0 {
		return DeadlineFence{}, &Error{InvalidArgument, "zero generation or deadline version"}
	}
	return DeadlineFence{Generation: generation, Version: version, Until: until}, nil
}

// RefreshDeadline can only shorten a heartbeat deadline. A separately audited
// higher-version extension may lengthen it after a fresh offset measurement.
func RefreshDeadline(previous DeadlineFence, generation, version uint64, expiryUTC, localNow time.Time, offsetBound time.Duration, authorizedExtension bool) (DeadlineFence, error) {
	if generation != previous.Generation || version < previous.Version || previous.Generation == 0 {
		return DeadlineFence{}, &Error{StaleGeneration, "deadline fence generation or version is stale"}
	}
	if localNow.IsZero() || !localNow.Before(previous.Until) {
		return DeadlineFence{}, &Error{expired, "local monotonic deadline has passed"}
	}
	if authorizedExtension && version <= previous.Version {
		return DeadlineFence{}, &Error{conflict, "extension requires a higher deadline version"}
	}
	until, err := calculateDeadline(expiryUTC, localNow, offsetBound)
	if err != nil {
		return DeadlineFence{}, err
	}
	if !authorizedExtension && until.After(previous.Until) {
		until = previous.Until
	}
	return DeadlineFence{Generation: generation, Version: version, Until: until}, nil
}

// CanStartSegment requires enough local monotonic authority for a complete
// indivisible segment plus its declared recovery margin. The server-side
// snapshot check is also required; neither check substitutes for the other.
func (f DeadlineFence) CanStartSegment(generation uint64, localNow time.Time, bound, recoveryMargin time.Duration) error {
	if generation == 0 || localNow.IsZero() || bound <= 0 || recoveryMargin < 0 {
		return &Error{InvalidArgument, "invalid generation, time, bound, or margin"}
	}
	if f.Generation != generation || f.Until.IsZero() {
		return &Error{StaleGeneration, "local deadline fence is absent or stale"}
	}
	if !localNow.Before(f.Until) {
		return &Error{expired, "local monotonic deadline has passed"}
	}
	if bound > f.Until.Sub(localNow)-recoveryMargin {
		return &Error{deadline, "insufficient monotonic lease time for segment and recovery"}
	}
	return nil
}

func calculateDeadline(expiryUTC, localNow time.Time, offsetBound time.Duration) (time.Time, error) {
	if expiryUTC.IsZero() || localNow.IsZero() || offsetBound < 0 || offsetBound > MaxClockOffset {
		return time.Time{}, &Error{InvalidArgument, "invalid or unbounded UTC offset"}
	}
	remaining := expiryUTC.Sub(localNow) - offsetBound - clockSafetyMargin
	if remaining <= 0 {
		return time.Time{}, &Error{expired, "conservative local deadline has passed"}
	}
	return localNow.Add(remaining), nil
}

// Validate checks structural invariants before a snapshot is loaded or stored.
func Validate(s Snapshot) error {
	if s.BoardID == "" {
		return &Error{InvalidArgument, "empty board ID"}
	}
	if len(s.Queue) > maxWaiters {
		return &Error{conflict, "board wait queue exceeds maximum"}
	}
	if s.AgentHighWater > s.Generation && s.Phase != Quarantined && s.Phase != Recovering {
		return &Error{conflict, "agent high-water exceeds server generation outside quarantine"}
	}
	if s.Lease != nil {
		lease := s.Lease
		if lease.ID == "" || lease.WaiterID == "" || lease.Holder == "" || lease.Reason == "" || lease.Generation == 0 || !validClass(lease.Class) || !validWaiterRestorePolicy(lease.Class, lease.RestorePolicy) || lease.GrantedAt.IsZero() || lease.RequestedDuration <= 0 || lease.RequestedDuration > classCeiling(lease.Class) || lease.DeadlineVersion == 0 || !lease.ExpiresAt.After(lease.GrantedAt) || lease.ExpiresAt.After(lease.GrantedAt.Add(classCeiling(lease.Class))) || lease.ContendedExtensionUsed < 0 || lease.ContendedExtensionUsed > 10*time.Minute {
			return &Error{conflict, "invalid retained lease"}
		}
		if lease.Generation > s.Generation {
			return &Error{conflict, "lease generation exceeds board generation"}
		}
		// A beat stamped before the grant it belongs to is evidence of a
		// replayed or misattributed report, not of a live holder.
		if !lease.LastHeartbeatAt.IsZero() && lease.LastHeartbeatAt.Before(lease.GrantedAt) {
			return &Error{conflict, "retained lease carries a heartbeat from before its grant"}
		}
		// The other end of the same window. holderHeartbeat records a beat
		// only through current(), which refuses one at or after the expiry
		// it is checked against, and ExpiresAt only ever moves later
		// (grantNext sets it, extend demands a strictly later one, nothing
		// shortens it). So a retained beat at or past expiry did not come
		// from this reducer, and the reading it produces is the damaging
		// one: ObserveHolderLiveness would report a holder seen alive after
		// its authority ended, which is the single fact the liveness report
		// exists to keep separate from expiry.
		if !lease.LastHeartbeatAt.IsZero() && !lease.LastHeartbeatAt.Before(lease.ExpiresAt) {
			return &Error{conflict, "retained lease carries a heartbeat from at or after its expiry"}
		}
		// The same window, for the stamp the handoff clock starts from.
		if err := checkYieldRequestWindow(lease); err != nil {
			return err
		}
		// The deadline itself, held to the grant and the extensions on
		// record. Same shape as the two windows above: a value only this
		// reducer writes, checked against what this reducer can produce.
		if err := checkDeadlineMatchesItsExtensions(lease); err != nil {
			return err
		}
		// The counter that deadline movement pays for, held to the same
		// record: a charge only extend can write, checked against what
		// extend can produce.
		if err := checkContendedBudgetIsAccountedFor(lease); err != nil {
			return err
		}

		if lease.HandoffTarget < 0 || lease.HandoffTarget > MaxHandoffBound {
			return &Error{conflict, "retained lease carries an out-of-range handoff target"}
		}
		// A target with no request behind it is a promise nobody made. It
		// would read as an outstanding deadline to anything measuring the
		// handoff, so it is refused rather than ignored.
		if lease.HandoffTarget != 0 && lease.YieldRequestedAt.IsZero() {
			return &Error{conflict, "retained lease carries a handoff target without a yield request"}
		}
		if lease.HandoffCohort != (YieldCohort{}) {
			if lease.YieldRequestedAt.IsZero() {
				return &Error{conflict, "retained lease carries a handoff cohort without a yield request"}
			}
			if err := ValidateYieldCohort(lease.HandoffCohort); err != nil {
				return &Error{conflict, "retained lease carries an invalid handoff cohort"}
			}
			// The recorded cohort is the bucket the completed handoff is
			// filed against, so one naming another board sends this
			// board's measurement into a stranger's history. Refused in
			// every phase, including the recovery ones that keep the
			// lease as evidence, which is where a bad row is most likely
			// to sit unread until something measures it.
			if err := checkCohortNamesBoard(lease.HandoffCohort, s.BoardID); err != nil {
				return &Error{conflict, "retained lease carries a handoff cohort for another board"}
			}
		} else if lease.HandoffTarget != 0 {
			return &Error{conflict, "retained lease carries a handoff target without its cohort"}
		}
	}
	switch s.Phase {
	case Ready:
		if s.Lease != nil {
			return &Error{conflict, "ready board retains lease"}
		}
	case GrantPending, Active, YieldRequested, Draining:
		if s.Lease == nil || s.Lease.Generation != s.Generation {
			return &Error{conflict, "live phase lacks valid current lease"}
		}
		if s.Phase != GrantPending && s.AgentHighWater != s.Generation {
			return &Error{conflict, "active grant has not been installed by agent"}
		}
		if (s.Phase == YieldRequested || s.Phase == Draining) && s.Lease.YieldRequestedAt.IsZero() {
			return &Error{conflict, "yield phase lacks request time"}
		}
		if err := checkYieldStampNeedsAYieldPhase(s.Phase, s.Lease); err != nil {
			return err
		}
	case RecoveryRequired, Recovering, Quarantined:
		// The old lease is retained as recovery evidence, if one existed.
	default:
		return &Error{InvalidArgument, fmt.Sprintf("unknown board phase %q", s.Phase)}
	}
	ids := make(map[string]struct{}, len(s.Queue))
	leaseIDs := make(map[string]struct{}, len(s.Queue))
	sequences := make(map[uint64]struct{}, len(s.Queue))
	for _, w := range s.Queue {
		if w.ID == "" || w.LeaseID == "" || w.Holder == "" || w.Reason == "" || !validClass(w.Class) || !validWaiterRestorePolicy(w.Class, w.RestorePolicy) || w.Duration <= 0 || w.Duration > classCeiling(w.Class) || w.QueuedAt.IsZero() || w.Sequence == 0 || w.Sequence > s.NextSequence {
			return &Error{conflict, "invalid waiter"}
		}
		if s.Lease != nil && (w.ID == s.Lease.WaiterID || w.LeaseID == s.Lease.ID) {
			return &Error{conflict, "queued waiter collides with retained lease"}
		}
		if _, found := ids[w.ID]; found {
			return &Error{conflict, "duplicate waiter ID"}
		}
		if _, found := leaseIDs[w.LeaseID]; found {
			return &Error{conflict, "duplicate queued lease ID"}
		}
		if _, found := sequences[w.Sequence]; found {
			return &Error{conflict, "duplicate queue sequence"}
		}
		ids[w.ID] = struct{}{}
		leaseIDs[w.LeaseID] = struct{}{}
		sequences[w.Sequence] = struct{}{}
	}
	// The queue's slice order, held to the sequences the loop above has just
	// proved distinct. Last, so a repeated sequence keeps its own refusal.
	if err := checkQueueIsInArrivalOrder(s.Queue); err != nil {
		return err
	}
	// The queue against the phase, last of all, so a waiter that is invalid
	// or out of order keeps the refusal naming the row at fault.
	if err := checkAReadyBoardKeepsNoWaiters(s.Phase, s.Queue); err != nil {
		return err
	}
	return nil
}
