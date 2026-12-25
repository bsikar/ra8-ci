// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package demand

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleEvent(t *testing.T, phase Phase) Event {
	t.Helper()
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	ev := Event{
		Adapter:    WebhookAdapter,
		DeliveryID: "deliv-100.1",
		Phase:      phase,
		JobID:      42001,
		RunID:      9001,
		RunAttempt: 1,
		Owner:      "bsikar",
		Repository: "ra8-ci",
		Workflow:   "ci",
		JobName:    "build-linux",
		CommitSHA:  "0123456789abcdef0123456789abcdef01234567",
		Labels:     []string{"self-hosted", "linux-x64"},
		QueuedAt:   base,
		ObservedAt: base.Add(5 * time.Second),
	}
	if phase != PhaseQueued {
		ev.RunnerName = "runner-01"
		ev.StartedAt = base.Add(10 * time.Second)
	}
	if phase == PhaseCompleted {
		ev.Conclusion = "success"
		ev.CompletedAt = base.Add(40 * time.Second)
	}
	return ev
}

func sampleWorkflowJobPayload(t *testing.T, action, status string, started, completed, conclusion *string) []byte {
	t.Helper()
	doc := map[string]any{
		"action": action,
		"workflow_job": map[string]any{
			"id":            42001,
			"run_id":        9001,
			"run_attempt":   2,
			"name":          "unit-tests",
			"workflow_name": "ci-main",
			"head_sha":      "0123456789abcdef0123456789abcdef01234567",
			"status":        status,
			"conclusion":    conclusion,
			"labels":        []string{"self-hosted", "ra8-linux"},
			"runner_name":   "az-runner-1",
			"created_at":    "2026-04-01T12:00:00Z",
			"started_at":    "",
			"completed_at":  completed,
		},
		"repository": map[string]any{
			"name":      "ra8-ci",
			"full_name": "bsikar/ra8-ci",
			"owner":     map[string]any{"login": "bsikar"},
		},
	}
	if started != nil {
		doc["workflow_job"].(map[string]any)["started_at"] = *started
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return raw
}

type memRecorder struct {
	mu     sync.Mutex
	events []Event
	err    error
}

func (m *memRecorder) Record(_ context.Context, ev Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, ev)
	return nil
}

func (m *memRecorder) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

type memOpenStore struct {
	mu       sync.Mutex
	open     []Event
	listErr  error
	recErr   error
	recorded []Event
}

func (s *memOpenStore) ListOpen(_ context.Context, _ int) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	out := make([]Event, len(s.open))
	copy(out, s.open)
	return out, nil
}

func (s *memOpenStore) Record(_ context.Context, ev Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recErr != nil {
		return s.recErr
	}
	s.recorded = append(s.recorded, ev)
	return nil
}

type stubJobSource struct {
	mu    sync.Mutex
	fn    func(ctx context.Context, owner, repo string, jobID int64) (jobSnapshot, bool, error)
	calls int
}

func (s *stubJobSource) Job(ctx context.Context, owner, repo string, jobID int64) (jobSnapshot, bool, error) {
	s.mu.Lock()
	s.calls++
	fn := s.fn
	s.mu.Unlock()
	return fn(ctx, owner, repo, jobID)
}

func TestEventBasicsValidateAndSupersedes(t *testing.T) {
	q := sampleEvent(t, PhaseQueued)
	ip := sampleEvent(t, PhaseInProgress)
	done := sampleEvent(t, PhaseCompleted)

	for _, ev := range []Event{q, ip, done} {
		if err := ev.Validate(); err != nil {
			t.Fatalf("expected valid %s event, got: %v", ev.Phase, err)
		}
	}
	if q.Key() != jobKey(42001, 1) || q.FullRepository() != "bsikar/ra8-ci" {
		t.Fatalf("unexpected identity key=%q repo=%q", q.Key(), q.FullRepository())
	}
	if Phase("unknown").Rank() != 0 || !ip.Supersedes(q) || !done.Supersedes(ip) || q.Supersedes(ip) || ip.Supersedes(ip) {
		t.Fatalf("unexpected Supersedes / Rank semantics")
	}
	otherAttempt := ip
	otherAttempt.RunAttempt = 2
	if otherAttempt.Supersedes(q) {
		t.Fatalf("different attempt must not supersede")
	}

	// Equal timestamps are explicitly allowed by checkTimestampsAgree.
	eq := done
	eq.StartedAt = eq.QueuedAt
	eq.CompletedAt = eq.QueuedAt
	if err := eq.Validate(); err != nil {
		t.Fatalf("equal timestamps must be accepted: %v", err)
	}

	manyLabels := make([]string, maxLabels+1)
	for i := range manyLabels {
		manyLabels[i] = "lbl-" + string(rune('a'+(i%26))) + "-" + strings.Repeat("x", i%3+1)
	}

	mutate := []struct {
		name string
		fn   func(*Event)
	}{
		{"empty adapter", func(e *Event) { e.Adapter = "" }},
		{"long adapter", func(e *Event) { e.Adapter = strings.Repeat("a", 65) }},
		{"bad delivery", func(e *Event) { e.DeliveryID = "../bad" }},
		{"bad phase", func(e *Event) { e.Phase = "waiting" }},
		{"bad job id", func(e *Event) { e.JobID = 0 }},
		{"bad run id", func(e *Event) { e.RunID = -1 }},
		{"bad run attempt low", func(e *Event) { e.RunAttempt = 0 }},
		{"bad run attempt high", func(e *Event) { e.RunAttempt = 1001 }},
		{"bad owner", func(e *Event) { e.Owner = "-bad" }},
		{"bad repo", func(e *Event) { e.Repository = "bad/repo" }},
		{"empty workflow", func(e *Event) { e.Workflow = "" }},
		{"empty job name", func(e *Event) { e.JobName = "" }},
		{"bad commit", func(e *Event) { e.CommitSHA = "ABCD" }},
		{"no labels", func(e *Event) { e.Labels = nil }},
		{"too many labels", func(e *Event) { e.Labels = manyLabels }},
		{"dup label", func(e *Event) { e.Labels = []string{"linux", "linux"} }},
		{"bad label", func(e *Event) { e.Labels = []string{"-invalid"} }},
		{"bad runner", func(e *Event) { e.RunnerName = "bad runner!" }},
		{"zero queued", func(e *Event) { e.QueuedAt = time.Time{} }},
		{"zero observed", func(e *Event) { e.ObservedAt = time.Time{} }},
		{"queued with start", func(e *Event) { *e = sampleEvent(t, PhaseQueued); e.StartedAt = e.QueuedAt }},
		{"queued with completed", func(e *Event) { *e = sampleEvent(t, PhaseQueued); e.CompletedAt = e.QueuedAt }},
		{"queued with conclusion", func(e *Event) { *e = sampleEvent(t, PhaseQueued); e.Conclusion = "success" }},
		{"in_progress no start", func(e *Event) { *e = sampleEvent(t, PhaseInProgress); e.StartedAt = time.Time{} }},
		{"in_progress with completed", func(e *Event) { *e = sampleEvent(t, PhaseInProgress); e.CompletedAt = e.StartedAt }},
		{"completed bad conclusion", func(e *Event) { *e = sampleEvent(t, PhaseCompleted); e.Conclusion = "bogus" }},
		{"completed zero time", func(e *Event) { *e = sampleEvent(t, PhaseCompleted); e.CompletedAt = time.Time{} }},
		{"started before queued", func(e *Event) { *e = sampleEvent(t, PhaseInProgress); e.StartedAt = e.QueuedAt.Add(-time.Second) }},
		{"completed before queued", func(e *Event) { *e = sampleEvent(t, PhaseCompleted); e.CompletedAt = e.QueuedAt.Add(-time.Second) }},
		{"completed before started", func(e *Event) { *e = sampleEvent(t, PhaseCompleted); e.CompletedAt = e.StartedAt.Add(-time.Second) }},
	}
	for _, tc := range mutate {
		ev := sampleEvent(t, PhaseCompleted)
		tc.fn(&ev)
		if err := ev.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", tc.name, err)
		}
	}
}

func TestNormalizeWorkflowJob(t *testing.T) {
	obs := time.Date(2026, 4, 1, 13, 0, 0, 0, time.FixedZone("CST", -6*3600))
	started := "2026-04-01T12:01:00Z"
	completed := "2026-04-01T12:05:00Z"
	concl := "success"

	rawDone := sampleWorkflowJobPayload(t, "completed", "completed", &started, &completed, &concl)
	ev, err := normalizeWorkflowJob(WebhookAdapter, "deliv-1", rawDone, obs)
	if err != nil {
		t.Fatalf("normalize completed: %v", err)
	}
	if ev.ObservedAt != obs.UTC() || ev.Phase != PhaseCompleted || ev.Conclusion != "success" {
		t.Fatalf("unexpected normalized event: %+v", ev)
	}

	rawQueued := sampleWorkflowJobPayload(t, "queued", "queued", nil, nil, nil)
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-2", rawQueued, obs); err != nil {
		t.Fatalf("normalize queued: %v", err)
	}

	rawWaiting := sampleWorkflowJobPayload(t, "waiting", "waiting", nil, nil, nil)
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-3", rawWaiting, obs); !errors.Is(err, errIgnored) {
		t.Fatalf("waiting action must return errIgnored, got %v", err)
	}

	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-4", nil, obs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty payload must fail")
	}
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-5", bytes.Repeat([]byte("a"), maxPayloadBytes+1), obs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized payload must fail")
	}
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-6", []byte("{bad"), obs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad json must fail")
	}
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-7", []byte(`{"action":""}`), obs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing action must fail")
	}
	rawMismatch := sampleWorkflowJobPayload(t, "queued", "in_progress", nil, nil, nil)
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-8", rawMismatch, obs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("status mismatch must fail")
	}
	badStart := "not-a-time"
	rawBadStart := sampleWorkflowJobPayload(t, "in_progress", "in_progress", &badStart, nil, nil)
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-9", rawBadStart, obs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad started_at must fail")
	}
	rawBadRepo := bytes.Replace(rawQueued, []byte(`"bsikar/ra8-ci"`), []byte(`"other/ra8-ci"`), 1)
	if _, err := normalizeWorkflowJob(WebhookAdapter, "deliv-10", rawBadRepo, obs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("repo full_name mismatch must fail")
	}
}

func TestWebhookServeHTTPAndConcurrency(t *testing.T) {
	secret := []byte("0123456789abcdef-secret")
	rec := &memRecorder{}
	if _, err := newWebhook(webhookConfig{Secret: []byte("short"), Recorder: rec}); err == nil {
		t.Fatalf("short secret must fail")
	}
	if _, err := newWebhook(webhookConfig{Secret: secret}); err == nil {
		t.Fatalf("nil recorder must fail")
	}
	if _, err := newWebhook(webhookConfig{Secret: secret, Recorder: rec, Adapter: strings.Repeat("a", 65)}); err == nil {
		t.Fatalf("long adapter must fail")
	}

	secCopy := append([]byte(nil), secret...)
	wh, err := newWebhook(webhookConfig{
		Secret:   secCopy,
		Recorder: rec,
		Now:      func() time.Time { return time.Date(2026, 4, 1, 12, 0, 5, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("newWebhook: %v", err)
	}
	// Mutating caller's slice must not affect webhook verification.
	secCopy[0] ^= 0xff

	// Nil receiver / nil request guards.
	wNil := httptest.NewRecorder()
	(*webhook)(nil).ServeHTTP(wNil, httptest.NewRequest(http.MethodPost, "/", nil))
	if wNil.Code != http.StatusInternalServerError {
		t.Fatalf("nil receiver expected 500, got %d", wNil.Code)
	}

	rawQueued := sampleWorkflowJobPayload(t, "queued", "queued", nil, nil, nil)
	rawWaiting := sampleWorkflowJobPayload(t, "waiting", "waiting", nil, nil, nil)
	validSig := signDelivery(secret, rawQueued)

	doReq := func(method, ct, event, deliv, sig string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/webhook", bytes.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		if event != "" {
			req.Header.Set(eventHeader, event)
		}
		if deliv != "" {
			req.Header.Set(deliveryHeader, deliv)
		}
		if sig != "" {
			req.Header.Set(signatureHeader, sig)
		}
		rr := httptest.NewRecorder()
		wh.ServeHTTP(rr, req)
		return rr
	}

	if rr := doReq(http.MethodGet, "application/json", "ping", "d1", "", nil); rr.Code != http.StatusMethodNotAllowed || rr.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET expected 405, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "text/plain", "ping", "d1", "", nil); rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain expected 415, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json", "ping", "../bad", "", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad delivery id expected 400, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json", "workflow_job", "d-big", validSig, bytes.Repeat([]byte(" "), maxPayloadBytes+1)); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body expected 413, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json", "workflow_job", "d-unsig", "sha256=deadbeef", rawQueued); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad sig expected 401, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json; charset=utf-8", "ping", "d-ping", signDelivery(secret, []byte(`{}`)), []byte(`{}`)); rr.Code != http.StatusOK {
		t.Fatalf("ping expected 200, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json", "push", "d-push", signDelivery(secret, []byte(`{}`)), []byte(`{}`)); rr.Code != http.StatusNoContent {
		t.Fatalf("non-workflow_job expected 204, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json", "workflow_job", "d-wait", signDelivery(secret, rawWaiting), rawWaiting); rr.Code != http.StatusNoContent {
		t.Fatalf("waiting action expected 204, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json", "workflow_job", "d-bad", signDelivery(secret, []byte(`{}`)), []byte(`{}`)); rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid workflow_job expected 400, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "application/json", "workflow_job", "d-ok", validSig, rawQueued); rr.Code != http.StatusAccepted {
		t.Fatalf("valid workflow_job expected 202, got %d", rr.Code)
	}

	// Recorder failure -> 503.
	rec.mu.Lock()
	rec.err = errors.New("db down")
	rec.mu.Unlock()
	if rr := doReq(http.MethodPost, "application/json", "workflow_job", "d-503", validSig, rawQueued); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("recorder error expected 503, got %d", rr.Code)
	}
	rec.mu.Lock()
	rec.err = nil
	rec.mu.Unlock()

	// Concurrent deliveries under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			rr := doReq(http.MethodPost, "application/json", "workflow_job", "d-conc-"+string(rune('a'+(n%26))), validSig, rawQueued)
			if rr.Code != http.StatusAccepted {
				t.Errorf("concurrent delivery %d got %d", n, rr.Code)
			}
		}(i)
	}
	wg.Wait()
	if rec.count() != 17 {
		t.Fatalf("expected 17 recorded events, got %d", rec.count())
	}
}

func TestRegistryAndConcurrency(t *testing.T) {
	if _, err := NewRegistry(nil); err == nil {
		t.Fatalf("nil recorder must fail")
	}
	rec := &memRecorder{}
	if _, err := NewRegistry(rec, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty extra adapter must fail")
	}
	reg, err := NewRegistry(rec, ScaleSetAdapter, WebhookAdapter)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	adapters := reg.Adapters()
	if len(adapters) != 3 || !reg.Enabled(ScaleSetAdapter) || reg.Enabled("unknown") {
		t.Fatalf("unexpected adapters: %v", adapters)
	}
	var nilReg *Registry
	if nilReg.Enabled(WebhookAdapter) || nilReg.Adapters() != nil {
		t.Fatalf("nil registry must be safe")
	}
	if err := nilReg.Submit(context.Background(), sampleEvent(t, PhaseQueued)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil submit expected ErrInvalid, got %v", err)
	}
	evDisabled := sampleEvent(t, PhaseQueued)
	evDisabled.Adapter = "other-adapter"
	if err := reg.Submit(context.Background(), evDisabled); !errors.Is(err, errAdapterDisabled) {
		t.Fatalf("disabled adapter expected errAdapterDisabled, got %v", err)
	}
	evNoAdapter := sampleEvent(t, PhaseQueued)
	evNoAdapter.Adapter = ""
	if err := reg.Record(context.Background(), evNoAdapter); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty adapter expected ErrInvalid, got %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = reg.Adapters()
			_ = reg.Enabled(ReconcileAdapter)
			ev := sampleEvent(t, PhaseQueued)
			ev.Adapter = ScaleSetAdapter
			if err := reg.Record(context.Background(), ev); err != nil {
				t.Errorf("concurrent Record failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if rec.count() != 16 {
		t.Fatalf("expected 16 registry writes, got %d", rec.count())
	}
}

func TestReconcilerPassInvariantsAndConcurrency(t *testing.T) {
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	store := &memOpenStore{}
	src := &stubJobSource{fn: func(context.Context, string, string, int64) (jobSnapshot, bool, error) {
		return jobSnapshot{}, false, nil
	}}

	if _, err := newReconciler(reconcilerConfig{}); err == nil {
		t.Fatalf("missing source/store must fail")
	}
	if _, err := newReconciler(reconcilerConfig{Source: src, Store: store, Grace: -1, MissingAfter: time.Minute, BatchSize: 5}); err == nil {
		t.Fatalf("negative grace must fail")
	}
	if _, err := newReconciler(reconcilerConfig{Source: src, Store: store, Grace: time.Minute, MissingAfter: 30 * time.Second, BatchSize: 5}); err == nil {
		t.Fatalf("missingAfter < grace must fail")
	}
	if _, err := newReconciler(reconcilerConfig{Source: src, Store: store, Grace: time.Second, MissingAfter: time.Minute, BatchSize: 0}); err == nil {
		t.Fatalf("zero batchSize must fail")
	}

	// Nil receiver / nil context.
	if _, err := (*reconciler)(nil).Pass(context.Background()); err == nil {
		t.Fatalf("nil reconciler must fail")
	}

	// Overflowing ListOpen must be refused.
	store.open = []Event{sampleEvent(t, PhaseQueued), sampleEvent(t, PhaseQueued)}
	rOverflow, err := newReconciler(reconcilerConfig{Source: src, Store: store, Grace: time.Second, MissingAfter: time.Minute, BatchSize: 1})
	if err != nil {
		t.Fatalf("newReconciler: %v", err)
	}
	if _, err := rOverflow.Pass(context.Background()); !errors.Is(err, errOpenDemandOverflows) {
		t.Fatalf("expected errOpenDemandOverflows, got %v", err)
	}

	// Rich pass exercising Waiting (grace), Advanced (with startTheJobAlreadyHad preserving StartedAt),
	// Unchanged (regressed to queued), Missing-Waiting, and Missing-Concluded (with future StartedAt clamped).
	now := base.Add(10 * time.Minute)
	eGrace := sampleEvent(t, PhaseQueued)
	eGrace.JobID = 1
	eGrace.ObservedAt = now.Add(-10 * time.Second)

	eAdvance := sampleEvent(t, PhaseInProgress)
	eAdvance.JobID = 2
	eAdvance.ObservedAt = base

	eRegress := sampleEvent(t, PhaseInProgress)
	eRegress.JobID = 3
	eRegress.ObservedAt = base

	eMissingWait := sampleEvent(t, PhaseQueued)
	eMissingWait.JobID = 4
	eMissingWait.QueuedAt = now.Add(-2 * time.Minute)
	eMissingWait.ObservedAt = base

	eMissingStale := sampleEvent(t, PhaseInProgress)
	eMissingStale.JobID = 5
	eMissingStale.QueuedAt = base
	eMissingStale.StartedAt = now.Add(30 * time.Second) // Forge clock ahead of host clock!
	eMissingStale.ObservedAt = base

	store.open = []Event{eGrace, eAdvance, eRegress, eMissingWait, eMissingStale}
	src.fn = func(_ context.Context, _, _ string, jobID int64) (jobSnapshot, bool, error) {
		switch jobID {
		case 2:
			// Completed snapshot omitting StartedAt -> startTheJobAlreadyHad keeps held StartedAt!
			return jobSnapshot{Phase: PhaseCompleted, Conclusion: "cancelled", CompletedAt: now}, true, nil
		case 3:
			// Regressed snapshot to queued -> Unchanged.
			return jobSnapshot{Phase: PhaseQueued}, true, nil
		default:
			return jobSnapshot{}, false, nil
		}
	}

	rec, err := newReconciler(reconcilerConfig{
		Source:       src,
		Store:        store,
		Grace:        time.Minute,
		MissingAfter: 5 * time.Minute,
		BatchSize:    5, // Exact match -> Truncated=true!
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("newReconciler: %v", err)
	}
	rep, err := rec.Pass(context.Background())
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if rep.Scanned != 5 || !rep.Truncated || rep.Waiting != 2 || rep.Advanced != 1 || rep.Unchanged != 1 || rep.Concluded != 1 || rep.Failed != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if len(store.recorded) != 2 {
		t.Fatalf("expected 2 writes, got %d", len(store.recorded))
	}
	if store.recorded[0].StartedAt != eAdvance.StartedAt {
		t.Fatalf("expected held StartedAt preserved, got %v", store.recorded[0].StartedAt)
	}
	if store.recorded[1].Conclusion != "stale" || !store.recorded[1].CompletedAt.Equal(eMissingStale.StartedAt) {
		t.Fatalf("expected conclusionStamp clamped to future StartedAt, got %+v", store.recorded[1])
	}

	// Abandon after maxReconcileFailures source errors.
	failStore := &memOpenStore{open: make([]Event, maxReconcileFailures+2)}
	for i := range failStore.open {
		ev := sampleEvent(t, PhaseQueued)
		ev.JobID = int64(100 + i)
		ev.ObservedAt = base
		failStore.open[i] = ev
	}
	failSrc := &stubJobSource{fn: func(context.Context, string, string, int64) (jobSnapshot, bool, error) {
		return jobSnapshot{}, false, errors.New("forge 502")
	}}
	rFail, err := newReconciler(reconcilerConfig{
		Source: failSrc, Store: failStore, Grace: time.Second, MissingAfter: time.Minute, BatchSize: 20,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("newReconciler fail: %v", err)
	}
	failRep, err := rFail.Pass(context.Background())
	if err == nil || failRep.Failed != maxReconcileFailures {
		t.Fatalf("expected abandon at %d failures, got rep=%+v err=%v", maxReconcileFailures, failRep, err)
	}

	// Concurrent passes under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := rec.Pass(context.Background()); err != nil {
				t.Errorf("concurrent Pass error: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzNormalizeWorkflowJob(f *testing.F) {
	f.Add("github-app", "deliv-1", []byte(`{"action":"queued","workflow_job":{"id":1,"run_id":2,"run_attempt":1,"name":"j","workflow_name":"w","head_sha":"0123456789abcdef0123456789abcdef01234567","status":"queued","labels":["linux"],"created_at":"2026-04-01T12:00:00Z"},"repository":{"name":"r","full_name":"o/r","owner":{"login":"o"}}}`))
	f.Add("github-app", "deliv-2", []byte(`{"action":"waiting"}`))
	f.Add("", "", []byte(`{`))
	obs := time.Date(2026, 4, 1, 12, 1, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, adapter, deliveryID string, payload []byte) {
		ev, err := normalizeWorkflowJob(adapter, deliveryID, payload, obs)
		if err == nil {
			if err := ev.Validate(); err != nil {
				t.Fatalf("normalized event failed Validate: %v", err)
			}
		}
	})
}

func FuzzWebhookSigned(f *testing.F) {
	f.Add("sha256=0000000000000000000000000000000000000000000000000000000000000000", []byte(`{"a":1}`))
	f.Add("", []byte{})
	secret := []byte("0123456789abcdef-fuzz-key")
	wh, err := newWebhook(webhookConfig{Secret: secret, Recorder: &memRecorder{}})
	if err != nil {
		f.Fatalf("newWebhook: %v", err)
	}
	f.Fuzz(func(t *testing.T, header string, body []byte) {
		_ = wh.signed(header, body)
		good := signDelivery(secret, body)
		if !wh.signed(good, body) {
			t.Fatalf("valid signature did not verify")
		}
	})
}
