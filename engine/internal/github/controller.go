package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// ReplayInbox exposes the durable unprocessed message queue. Pending must
// return messages in receipt order and MarkProcessed must be idempotent.
type ReplayInbox interface {
	Inbox
	Pending(context.Context, int) ([]Message, error)
	MarkProcessed(context.Context, Message) error
}

// completedJobLookup is an optional ReplayInbox extension that reports which
// job IDs already have durable Completed events in the scale set's inbox.
type completedJobLookup interface {
	CompletedJobIDs(context.Context, []string) (map[string]struct{}, error)
}

var _ completedJobLookup = (*StoreInbox)(nil)

// Handler must make its effects idempotent by scale-set/session/message ID.
// Process records desired capacity and lifecycle events before returning; a
// controller crash may cause the same message to be delivered again.
type Handler interface {
	Process(context.Context, Message) error
	Reconcile(context.Context, Statistics) error
}

// Admission controls whether a GitHub job may be acquired or dispatched.
// Implementations should validate repository, workflow ref, event and labels
// against trusted configuration, not against untrusted job-provided commands.
type Admission interface {
	Allow(context.Context, Job) error
}

// DemandObserver is told about every scale-set message the controller has
// finished handing to its handler. ScaleSetSource is the one implementation:
// it states the message's jobs as demand when the scale-set adapter is on,
// and reads nothing when it is off.
type DemandObserver interface {
	Observe(context.Context, Message) (ScaleSetReport, error)
}

var _ DemandObserver = (*ScaleSetSource)(nil)

// CapacityFunc returns the dynamic maximum runner capacity to advertise on
// the next scale-set poll.
type CapacityFunc func(context.Context) (int, error)

// AcquireGateFunc checks whether an Available job may be acquired right now,
// given the jobs already accepted for acquisition in the current message batch.
// Returning an error wrapping store.ErrCapacityReached (for example
// scaler.ErrHILBranchConflict) defers AcquireJobs so online runners in a
// conflicting privilege domain cannot pick up the job.
type AcquireGateFunc func(ctx context.Context, job Job, batch []Job) error

// Controller polls the official scale-set client while preserving an inbox
// across acknowledgement and callback failures. It never runs workflow code.
type Controller struct {
	client             listener.Client
	inbox              ReplayInbox
	handler            Handler
	admission          Admission
	scaleSetID         int
	maxRunners         int
	processTimeout     time.Duration
	reconcileInterval  time.Duration
	demand             DemandObserver
	demandReport       func(ScaleSetReport, error)
	capacity           CapacityFunc
	acquireGate        AcquireGateFunc
	deferred           []Message
	inFlightAcquired   map[string]inFlightAcquireEntry
	inFlightTTL        time.Duration
	now                func() time.Time
	dispatchRetries    map[string]dispatchRetryState
	maxDispatchRetries int
	retryBackoff       func(attempt int) time.Duration
}

type inFlightAcquireEntry struct {
	job        Job
	acquiredAt time.Time
}

type dispatchRetryState struct {
	attempts    int
	nextRetryAt time.Time
}

const (
	defaultReconcileInterval  = 15 * time.Second
	defaultInFlightAcquireTTL = 5 * time.Minute
	defaultMaxDispatchRetries = 5
)

func defaultDispatchRetryBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return 2 * time.Second
	}
	shift := min(attempt-1, 4)
	d := (2 * time.Second) << shift
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func (c *Controller) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

func isPermanentDispatchError(err error) bool {
	return errors.Is(err, ErrJobRejected) || errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrDenied)
}

// NewController requires every safety dependency and a bounded callback time.
func NewController(client listener.Client, inbox ReplayInbox, handler Handler, admission Admission, scaleSetID, maxRunners int, processTimeout time.Duration) (*Controller, error) {
	if client == nil || inbox == nil || handler == nil || admission == nil || scaleSetID <= 0 || maxRunners < 0 || processTimeout <= 0 {
		return nil, errors.New("github controller requires client, inbox, handler, admission, valid capacity and timeout")
	}
	guard, err := newGuardedClient(client, inbox, scaleSetID)
	if err != nil {
		return nil, err
	}
	return &Controller{
		client:            guard,
		inbox:             inbox,
		handler:           handler,
		admission:         admission,
		scaleSetID:        scaleSetID,
		maxRunners:        maxRunners,
		processTimeout:    processTimeout,
		reconcileInterval: defaultReconcileInterval,
		inFlightTTL:       defaultInFlightAcquireTTL,
	}, nil
}

// ObserveDemand attaches the optional demand observer. Call it before Run.
// report, when not nil, receives every observation's report and error so the
// caller can log them; an observation never fails the message it describes.
func (c *Controller) ObserveDemand(observer DemandObserver, report func(ScaleSetReport, error)) error {
	if c == nil || observer == nil {
		return errors.New("demand observation requires a controller and an observer")
	}
	c.demand = observer
	c.demandReport = report
	return nil
}

// SetCapacityFunc attaches an optional callback queried before each scale-set
// poll to dynamically clamp the advertised runner capacity. Call it before Run.
func (c *Controller) SetCapacityFunc(fn CapacityFunc) {
	if c == nil {
		return
	}
	c.capacity = fn
}

// SetAcquireGate attaches an optional pre-acquire gate checked before calling
// AcquireJobs on Available jobs. Call it before Run.
func (c *Controller) SetAcquireGate(fn AcquireGateFunc) {
	if c == nil {
		return
	}
	c.acquireGate = fn
}

func (c *Controller) nowTime() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

func (c *Controller) effectiveInFlightTTL() time.Duration {
	if c != nil && c.inFlightTTL > 0 {
		return c.inFlightTTL
	}
	return defaultInFlightAcquireTTL
}

func inFlightAcquireKey(job Job) string {
	if job.JobID != "" {
		return "job:" + job.JobID
	}
	if job.RunnerRequestID > 0 {
		return fmt.Sprintf("req:%d", job.RunnerRequestID)
	}
	return ""
}

func (c *Controller) pruneExpiredInFlight(now time.Time) {
	if len(c.inFlightAcquired) == 0 {
		return
	}
	ttl := c.effectiveInFlightTTL()
	for k, entry := range c.inFlightAcquired {
		if now.Sub(entry.acquiredAt) >= ttl {
			delete(c.inFlightAcquired, k)
		}
	}
}

func (c *Controller) recordInFlightAcquired(jobs []Job) {
	if len(jobs) == 0 {
		return
	}
	now := c.nowTime()
	if c.inFlightAcquired == nil {
		c.inFlightAcquired = make(map[string]inFlightAcquireEntry, len(jobs))
	}
	c.pruneExpiredInFlight(now)
	for _, job := range jobs {
		if key := inFlightAcquireKey(job); key != "" {
			c.inFlightAcquired[key] = inFlightAcquireEntry{job: job, acquiredAt: now}
		}
	}
}

func (c *Controller) clearInFlightAcquired(jobs []Job) {
	if len(c.inFlightAcquired) == 0 || len(jobs) == 0 {
		return
	}
	for _, job := range jobs {
		if job.JobID != "" {
			delete(c.inFlightAcquired, "job:"+job.JobID)
		}
		if job.RunnerRequestID > 0 {
			delete(c.inFlightAcquired, fmt.Sprintf("req:%d", job.RunnerRequestID))
		}
		if job.JobID != "" || job.RunnerRequestID > 0 {
			for k, entry := range c.inFlightAcquired {
				if (job.JobID != "" && entry.job.JobID == job.JobID) ||
					(job.RunnerRequestID > 0 && entry.job.RunnerRequestID == job.RunnerRequestID) {
					delete(c.inFlightAcquired, k)
				}
			}
		}
	}
}

func (c *Controller) activeAcquireBatch(assigned, toAcquire []Job) []Job {
	c.pruneExpiredInFlight(c.nowTime())
	batch := make([]Job, 0, len(c.inFlightAcquired)+len(assigned)+len(toAcquire))
	for _, entry := range c.inFlightAcquired {
		batch = append(batch, entry.job)
	}
	batch = append(batch, assigned...)
	batch = append(batch, toAcquire...)
	return batch
}

// Run reconciles unresolved reservations before replaying acknowledged messages
// and polling for new ones, and keeps reconciling periodically even under
// continuous message traffic. A failure stops this listener so the supervisor
// can restart it without silently losing work.
func (c *Controller) Run(ctx context.Context) error {
	if c == nil || c.client == nil || ctx == nil {
		return errors.New("github controller requires non-nil controller, client, and context")
	}
	session := c.client.Session()
	if session.Statistics == nil {
		return errors.New("github session lacks statistics")
	}
	if err := c.reconcile(ctx, stats(session.Statistics)); err != nil {
		return err
	}
	lastReconcile := time.Now()
	if err := c.replay(ctx); err != nil {
		return err
	}
	reconcileInterval := c.reconcileInterval
	if reconcileInterval <= 0 {
		reconcileInterval = defaultReconcileInterval
	}
	lastMessageID := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Since(lastReconcile) >= reconcileInterval {
			sessNow := c.client.Session()
			if sessNow.Statistics == nil {
				return errors.New("github session lost statistics")
			}
			current := sessNow.Statistics
			if err := c.reconcile(ctx, stats(current)); err != nil {
				return err
			}
			lastReconcile = time.Now()
		}
		maxCap := c.maxRunners
		if len(c.deferred) > 0 {
			maxCap = 0
		} else if c.capacity != nil {
			dynamicCap, err := c.capacity(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// Fail closed: advertise 0 capacity when capacity/budget probe fails.
				maxCap = 0
			} else if dynamicCap < 0 {
				maxCap = 0
			} else if dynamicCap < maxCap {
				maxCap = dynamicCap
			}
		}
		message, err := c.client.GetMessage(ctx, lastMessageID, maxCap)
		if err != nil {
			return fmt.Errorf("poll github scale set: %w", err)
		}
		if message == nil {
			if len(c.deferred) > 0 {
				if err := c.drainDeferred(ctx); err != nil {
					return err
				}
				if len(c.deferred) == 0 {
					continue
				}
			}
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		entry, err := normalize(c.scaleSetID, c.client.Session().SessionID.String(), message)
		if err != nil {
			return err
		}
		filtered, err := c.filterAdmitted(ctx, entry)
		if err != nil {
			return err
		}
		if err := c.client.DeleteMessage(ctx, message.MessageID); err != nil {
			return fmt.Errorf("acknowledge persisted github message: %w", err)
		}
		deferred, err := c.processEntry(ctx, filtered, false)
		if err != nil {
			return err
		}
		lastMessageID = message.MessageID
		session.Statistics = message.Statistics
		if !deferred && len(c.deferred) > 0 && (len(entry.Completed) > 0 || len(entry.Started) > 0) {
			if err := c.drainDeferred(ctx); err != nil {
				return err
			}
		}
	}
}

func (c *Controller) replayCompletedJobIDs(ctx context.Context, pending []Message) (map[string]struct{}, error) {
	completed := make(map[string]struct{})
	candidateSet := make(map[string]struct{})
	for _, entry := range pending {
		for _, job := range entry.Completed {
			if isCompletedJobEvent(job) {
				completed[job.JobID] = struct{}{}
			}
		}
		for _, list := range [][]Job{entry.Available, entry.Assigned, entry.Started} {
			for _, job := range list {
				if job.JobID != "" {
					candidateSet[job.JobID] = struct{}{}
				}
			}
		}
	}
	if len(candidateSet) == 0 {
		return completed, nil
	}
	lookup, ok := c.inbox.(completedJobLookup)
	if !ok {
		return completed, nil
	}
	candidates := make([]string, 0, len(candidateSet))
	for id := range candidateSet {
		if _, already := completed[id]; !already {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 0 {
		return completed, nil
	}
	durable, err := lookup.CompletedJobIDs(ctx, candidates)
	if err != nil {
		return nil, fmt.Errorf("lookup completed github inbox jobs: %w", err)
	}
	for id := range durable {
		completed[id] = struct{}{}
	}
	return completed, nil
}

func (c *Controller) replay(ctx context.Context) error {
	deferredKeys := make(map[string]struct{})
	for {
		pending, err := c.inbox.Pending(ctx, 64)
		if err != nil {
			return fmt.Errorf("read github inbox: %w", err)
		}
		if len(pending) == 0 {
			return nil
		}
		completedIDs, err := c.replayCompletedJobIDs(ctx, pending)
		if err != nil {
			return err
		}
		progressed := false
		for _, entry := range pending {
			if entry.ScaleSetID != c.scaleSetID {
				return fmt.Errorf("foreign scale set %d in inbox", entry.ScaleSetID)
			}
			key := fmt.Sprintf("%s:%d", entry.SessionID, entry.MessageID)
			if _, seen := deferredKeys[key]; seen {
				continue
			}
			if len(completedIDs) > 0 {
				entry.Available = filterJobsWithoutID(entry.Available, completedIDs)
				entry.Assigned = filterJobsWithoutID(entry.Assigned, completedIDs)
				entry.Started = filterJobsWithoutID(entry.Started, completedIDs)
			}
			filtered, err := c.filterAdmitted(ctx, entry)
			if err != nil {
				return err
			}
			deferred, err := c.processEntry(ctx, filtered, false)
			if err != nil {
				return err
			}
			if deferred {
				deferredKeys[key] = struct{}{}
			} else {
				progressed = true
			}
		}
		if !progressed {
			return nil
		}
	}
}

func (c *Controller) filterAdmitted(ctx context.Context, entry Message) (Message, error) {
	filtered := entry
	var err error
	filtered.Available, err = c.filterJobList(ctx, entry.Available)
	if err != nil {
		return Message{}, err
	}
	filtered.Assigned, err = c.filterJobList(ctx, entry.Assigned)
	if err != nil {
		return Message{}, err
	}
	return filtered, nil
}

func (c *Controller) filterJobList(ctx context.Context, jobs []Job) ([]Job, error) {
	if len(jobs) == 0 {
		return jobs, nil
	}
	kept := make([]Job, 0, len(jobs))
	for _, job := range jobs {
		err := c.admission.Allow(ctx, job)
		if err == nil {
			kept = append(kept, job)
			continue
		}
		if errors.Is(err, ErrJobRejected) {
			if line, mErr := json.Marshal(map[string]any{
				"status":       "job_rejected",
				"kind":         job.Kind,
				"job_id":       job.JobID,
				"workflow_ref": job.WorkflowRef,
				"error":        err.Error(),
			}); mErr == nil {
				_, _ = os.Stderr.Write(append(line, '\n'))
			}
			continue
		}
		return nil, fmt.Errorf("github job admission: %w", err)
	}
	return kept, nil
}

func (c *Controller) drainDeferred(ctx context.Context) error {
	for len(c.deferred) > 0 {
		stillDeferred, err := c.processEntry(ctx, c.deferred[0], true)
		if err != nil {
			return err
		}
		if stillDeferred {
			return nil
		}
		c.deferred = c.deferred[1:]
	}
	return nil
}

func (c *Controller) processEntry(parent context.Context, entry Message, isDeferred bool) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), c.processTimeout)
	defer cancel()
	var err error
	entry, err = c.pruneAlreadySettled(ctx, entry)
	if err != nil {
		return false, err
	}
	c.clearInFlightAcquired(entry.Started)
	c.clearInFlightAcquired(entry.Completed)
	var deferredAvailable []Job
	if len(entry.Available) > 0 {
		toAcquire := make([]Job, 0, len(entry.Available))
		for _, job := range entry.Available {
			if c.acquireGate != nil {
				batch := c.activeAcquireBatch(entry.Assigned, toAcquire)
				if gateErr := c.acquireGate(ctx, job, batch); gateErr != nil {
					if errors.Is(gateErr, store.ErrCapacityReached) || errors.Is(gateErr, store.ErrCloudSpendCapReached) {
						deferredAvailable = append(deferredAvailable, job)
						continue
					}
					return false, fmt.Errorf("gate github job acquisition: %w", gateErr)
				}
			}
			toAcquire = append(toAcquire, job)
		}
		if len(toAcquire) > 0 {
			ids := make([]int64, 0, len(toAcquire))
			for _, job := range toAcquire {
				ids = append(ids, job.RunnerRequestID)
			}
			if _, err := c.client.AcquireJobs(ctx, ids); err != nil {
				return false, fmt.Errorf("acquire github jobs: %w", err)
			}
			c.recordInFlightAcquired(toAcquire)
		}
	}
	assignedIDs := make(map[string]struct{}, len(entry.Assigned))
	for _, job := range entry.Assigned {
		assignedIDs[job.JobID] = struct{}{}
	}
	readyStarted := filterJobsWithoutID(entry.Started, assignedIDs)
	readyCompleted := filterJobsWithoutID(entry.Completed, assignedIDs)
	if len(readyStarted) > 0 || len(readyCompleted) > 0 {
		ready := Message{
			ScaleSetID: entry.ScaleSetID,
			SessionID:  entry.SessionID,
			MessageID:  entry.MessageID,
			Statistics: entry.Statistics,
			Started:    readyStarted,
			Completed:  readyCompleted,
		}
		if err := c.handler.Process(ctx, ready); err != nil {
			return false, fmt.Errorf("process github message: %w", err)
		}
	}
	if !isDeferred {
		if err := c.pruneDeferredSettled(ctx, entry.Started, entry.Completed); err != nil {
			return false, err
		}
	}
	assignedDeferred, err := c.dispatchAssignedJobs(parent, entry, isDeferred)
	if err != nil {
		return false, err
	}
	if len(deferredAvailable) > 0 {
		if assignedDeferred {
			if isDeferred {
				c.deferred[0].Available = deferredAvailable
			} else {
				c.deferred[len(c.deferred)-1].Available = deferredAvailable
			}
		} else {
			rem := entry
			rem.Available = deferredAvailable
			rem.Assigned = nil
			rem.Started = nil
			rem.Completed = nil
			if isDeferred {
				c.deferred[0] = rem
			} else {
				c.deferred = append(c.deferred, rem)
			}
		}
		return true, nil
	}
	if assignedDeferred {
		return true, nil
	}
	c.observeDemand(ctx, entry)
	if err := c.inbox.MarkProcessed(ctx, entry); err != nil {
		return false, fmt.Errorf("mark github message processed: %w", err)
	}
	return false, nil
}

func (c *Controller) dispatchAssignedJobs(parent context.Context, entry Message, isDeferred bool) (bool, error) {
	if len(entry.Assigned) == 0 {
		return false, nil
	}
	now := c.currentTime()
	var (
		readyJobs   []Job
		backoffJobs []Job
	)
	for _, job := range entry.Assigned {
		if st, ok := c.dispatchRetries[job.JobID]; ok && now.Before(st.nextRetryAt) {
			backoffJobs = append(backoffJobs, job)
			continue
		}
		readyJobs = append(readyJobs, job)
	}
	var deferredJobs []Job
	deferredJobs = append(deferredJobs, backoffJobs...)
	if len(readyJobs) > 0 {
		errs := make([]error, len(readyJobs))
		if len(readyJobs) == 1 {
			jobCtx, jobCancel := context.WithTimeout(context.WithoutCancel(parent), c.processTimeout)
			errs[0] = c.handler.Process(jobCtx, singleAssignedMessage(entry, readyJobs[0]))
			jobCancel()
		} else {
			workers := max(1, c.maxRunners)
			if workers > len(readyJobs) {
				workers = len(readyJobs)
			}
			sem := make(chan struct{}, workers)
			var wg sync.WaitGroup
			for i, job := range readyJobs {
				sem <- struct{}{}
				wg.Add(1)
				go func(idx int, j Job) {
					defer wg.Done()
					defer func() { <-sem }()
					jobCtx, jobCancel := context.WithTimeout(context.WithoutCancel(parent), c.processTimeout)
					defer jobCancel()
					errs[idx] = c.handler.Process(jobCtx, singleAssignedMessage(entry, j))
				}(i, job)
			}
			wg.Wait()
		}

		maxRetries := c.maxDispatchRetries
		if maxRetries <= 0 {
			maxRetries = defaultMaxDispatchRetries
		}
		backoffFn := c.retryBackoff
		if backoffFn == nil {
			backoffFn = defaultDispatchRetryBackoff
		}
		for i, err := range errs {
			job := readyJobs[i]
			if err == nil {
				delete(c.dispatchRetries, job.JobID)
				c.clearInFlightAcquired([]Job{job})
				continue
			}
			if errors.Is(err, store.ErrCapacityReached) || errors.Is(err, store.ErrCloudSpendCapReached) {
				deferredJobs = append(deferredJobs, job)
				continue
			}
			if parent.Err() != nil {
				return false, parent.Err()
			}
			if errors.Is(err, store.ErrUnavailable) {
				return false, fmt.Errorf("process github message: %w", err)
			}
			if !isPermanentDispatchError(err) {
				if c.dispatchRetries == nil {
					c.dispatchRetries = make(map[string]dispatchRetryState)
				}
				st := c.dispatchRetries[job.JobID]
				st.attempts++
				if st.attempts < maxRetries {
					delay := backoffFn(st.attempts)
					st.nextRetryAt = c.currentTime().Add(delay)
					c.dispatchRetries[job.JobID] = st
					deferredJobs = append(deferredJobs, job)
					if line, mErr := json.Marshal(map[string]any{
						"status":        "job_dispatch_retry_deferred",
						"scale_set_id":  entry.ScaleSetID,
						"message_id":    entry.MessageID,
						"job_id":        job.JobID,
						"workflow_ref":  job.WorkflowRef,
						"display_name":  job.DisplayName,
						"attempt":       st.attempts,
						"max_attempts":  maxRetries,
						"retry_delay_s": delay.Seconds(),
						"error":         err.Error(),
					}); mErr == nil {
						_, _ = os.Stderr.Write(append(line, '\n'))
					}
					continue
				}
				delete(c.dispatchRetries, job.JobID)
			} else {
				delete(c.dispatchRetries, job.JobID)
			}
			if line, mErr := json.Marshal(map[string]any{
				"status":       "job_dispatch_failed",
				"scale_set_id": entry.ScaleSetID,
				"message_id":   entry.MessageID,
				"job_id":       job.JobID,
				"workflow_ref": job.WorkflowRef,
				"display_name": job.DisplayName,
				"error":        err.Error(),
			}); mErr == nil {
				_, _ = os.Stderr.Write(append(line, '\n'))
			}
		}
	}
	if len(deferredJobs) > 0 {
		rem := entry
		rem.Available = nil
		rem.Assigned = deferredJobs
		remIDs := make(map[string]struct{}, len(rem.Assigned))
		for _, rj := range rem.Assigned {
			remIDs[rj.JobID] = struct{}{}
		}
		rem.Started = filterJobsWithID(entry.Started, remIDs)
		rem.Completed = filterJobsWithID(entry.Completed, remIDs)
		if isDeferred {
			c.deferred[0] = rem
		} else {
			c.deferred = append(c.deferred, rem)
		}
		return true, nil
	}
	return false, nil
}

func singleAssignedMessage(entry Message, job Job) Message {
	single := map[string]struct{}{job.JobID: {}}
	return Message{
		ScaleSetID: entry.ScaleSetID,
		SessionID:  entry.SessionID,
		MessageID:  entry.MessageID,
		Statistics: entry.Statistics,
		Assigned:   []Job{job},
		Started:    filterJobsWithID(entry.Started, single),
		Completed:  filterJobsWithID(entry.Completed, single),
	}
}

func isCompletedJobEvent(job Job) bool {
	return (job.Kind == "" || job.Kind == "JobCompleted") && job.JobID != ""
}

func isStartedJobEvent(job Job) bool {
	return (job.Kind == "" || job.Kind == "JobStarted") && job.JobID != ""
}

// pruneAlreadySettled drops Available and Assigned entries for jobs that
// already have a Started or Completed event in the same message, or a durable
// Completed event in the inbox. Catch-up messages after a restart or delay can
// bundle JobAssigned alongside JobStarted/JobCompleted for the same job;
// pruning before dispatch avoids provisioning duplicate VMs for settled work
// while keeping the Completed and active Started events intact for teardown
// and claim tracking.
func (c *Controller) pruneAlreadySettled(ctx context.Context, entry Message) (Message, error) {
	completedIDs := make(map[string]struct{})
	for _, job := range entry.Completed {
		if isCompletedJobEvent(job) {
			completedIDs[job.JobID] = struct{}{}
		}
	}
	if lookup, ok := c.inbox.(completedJobLookup); ok {
		candidateSet := make(map[string]struct{})
		for _, list := range [][]Job{entry.Available, entry.Assigned, entry.Started} {
			for _, job := range list {
				if job.JobID == "" {
					continue
				}
				if _, already := completedIDs[job.JobID]; !already {
					candidateSet[job.JobID] = struct{}{}
				}
			}
		}
		if len(candidateSet) > 0 {
			candidates := make([]string, 0, len(candidateSet))
			for id := range candidateSet {
				candidates = append(candidates, id)
			}
			durable, err := lookup.CompletedJobIDs(ctx, candidates)
			if err != nil {
				return Message{}, fmt.Errorf("lookup completed github inbox jobs: %w", err)
			}
			for id := range durable {
				completedIDs[id] = struct{}{}
			}
		}
	}

	skipDispatchIDs := make(map[string]struct{}, len(completedIDs)+len(entry.Started))
	for id := range completedIDs {
		skipDispatchIDs[id] = struct{}{}
	}
	for _, job := range entry.Started {
		if isStartedJobEvent(job) {
			skipDispatchIDs[job.JobID] = struct{}{}
		}
	}

	if len(skipDispatchIDs) > 0 {
		entry.Available = filterJobsWithoutID(entry.Available, skipDispatchIDs)
		entry.Assigned = filterJobsWithoutID(entry.Assigned, skipDispatchIDs)
	}
	if len(completedIDs) > 0 {
		entry.Started = filterJobsWithoutID(entry.Started, completedIDs)
	}
	return entry, nil
}

func (c *Controller) pruneDeferredSettled(ctx context.Context, started, completed []Job) error {
	if len(c.deferred) == 0 || (len(started) == 0 && len(completed) == 0) {
		return nil
	}
	startedIDs := make(map[string]struct{})
	for _, job := range started {
		if isStartedJobEvent(job) {
			startedIDs[job.JobID] = struct{}{}
		}
	}
	completedIDs := make(map[string]struct{})
	for _, job := range completed {
		if isCompletedJobEvent(job) {
			completedIDs[job.JobID] = struct{}{}
		}
	}
	if len(startedIDs) == 0 && len(completedIDs) == 0 {
		return nil
	}
	skipDispatchIDs := make(map[string]struct{}, len(startedIDs)+len(completedIDs))
	for id := range startedIDs {
		skipDispatchIDs[id] = struct{}{}
		delete(c.dispatchRetries, id)
	}
	for id := range completedIDs {
		skipDispatchIDs[id] = struct{}{}
		delete(c.dispatchRetries, id)
	}
	kept := c.deferred[:0]
	for _, def := range c.deferred {
		def.Available = filterJobsWithoutID(def.Available, skipDispatchIDs)
		def.Assigned = filterJobsWithoutID(def.Assigned, skipDispatchIDs)
		def.Started = filterJobsWithoutID(def.Started, skipDispatchIDs)
		if len(completedIDs) > 0 {
			def.Completed = filterJobsWithoutID(def.Completed, completedIDs)
		}
		if len(def.Available) == 0 && len(def.Assigned) == 0 {
			if err := c.inbox.MarkProcessed(ctx, def); err != nil {
				return fmt.Errorf("mark pruned deferred github message processed: %w", err)
			}
			continue
		}
		kept = append(kept, def)
	}
	c.deferred = kept
	return nil
}

func filterJobsWithID(jobs []Job, ids map[string]struct{}) []Job {
	var out []Job
	for _, job := range jobs {
		if _, ok := ids[job.JobID]; ok {
			out = append(out, job)
		}
	}
	return out
}

func filterJobsWithoutID(jobs []Job, ids map[string]struct{}) []Job {
	var out []Job
	for _, job := range jobs {
		if _, ok := ids[job.JobID]; !ok {
			out = append(out, job)
		}
	}
	return out
}

// observeDemand hands a processed message to the demand observer, if any.
// It never returns an error: the scale-set adapter is optional evidence, the
// webhook and the reconcile pass cover what it misses, and a metadata outage
// must not hold up runners.
func (c *Controller) observeDemand(ctx context.Context, entry Message) {
	if c.demand == nil {
		return
	}
	report, err := c.demand.Observe(ctx, entry)
	if c.demandReport != nil {
		c.demandReport(report, err)
	}
}

func (c *Controller) reconcile(parent context.Context, statistics Statistics) error {
	ctx, cancel := context.WithTimeout(parent, c.processTimeout)
	defer cancel()
	if err := c.handler.Reconcile(ctx, statistics); err != nil {
		return fmt.Errorf("reconcile github scale set: %w", err)
	}
	return nil
}

func stats(src *scaleset.RunnerScaleSetStatistic) Statistics {
	return Statistics{Assigned: src.TotalAssignedJobs, Running: src.TotalRunningJobs, Registered: src.TotalRegisteredRunners, Busy: src.TotalBusyRunners, Idle: src.TotalIdleRunners}
}
