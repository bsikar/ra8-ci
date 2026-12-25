// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

type multiErr []error

func (m multiErr) Error() string   { return "multi" }
func (m multiErr) Unwrap() []error { return m }

func sampleAssignment() protocol.Assignment {
	now := time.Now().UTC()
	sha := strings.Repeat("a", 64)
	commit := strings.Repeat("b", 40)
	return protocol.Assignment{
		SchemaVersion:     protocol.Version,
		AssignmentID:      "0195f000-0000-7000-8000-000000000001",
		AttemptID:         "0195f000-0000-7000-8000-000000000002",
		AssignmentVersion: 3,
		FencingToken:      7,
		Task:              protocol.TaskRef{Name: "unit-check", Version: 1},
		CatalogSHA256:     sha,
		Source: protocol.SourceRef{
			Algorithm:      "git-archive-recursive-v1",
			Commit:         commit,
			SnapshotSHA256: sha,
		},
		DeadlineAt:  now.Add(5 * time.Minute),
		RemainingMS: 300_000,
	}
}

func sampleHostFacts(at time.Time) protocol.HostFacts {
	return protocol.HostFacts{
		Cores:        4,
		RAMBytes:     1 << 30,
		RAMFreeBytes: 512 << 20,
		Load1:        0.5,
		LoadKind:     "linux-loadavg",
		OS:           "linux",
		Arch:         "amd64",
		CapturedAt:   at,
	}
}

func TestAgentEveryLeafIsWrappedJoinAndNilMembers(t *testing.T) {
	realErr := errors.New("disk full")
	wrappedMixed := fmt.Errorf("execute step: %w", errors.Join(context.Canceled, realErr))
	if everyLeafIs(wrappedMixed, context.Canceled) {
		t.Fatal("wrapped join containing a non-cancel error must not be treated as cancel-only")
	}
	res := executor.Result{Cancelled: true}
	if endedTheAttempt(res, wrappedMixed) {
		t.Fatal("endedTheAttempt must not forgive a real error wrapped beside context.Canceled")
	}

	wrappedPure := fmt.Errorf("execute step: %w", errors.Join(
		fmt.Errorf("stdout: %w", context.Canceled),
		context.Canceled,
	))
	if !everyLeafIs(wrappedPure, context.Canceled) {
		t.Fatal("pure nested cancel join must satisfy everyLeafIs")
	}
	if !endedTheAttempt(res, wrappedPure) {
		t.Fatal("endedTheAttempt must accept pure nested cancel join")
	}
	if everyLeafIs(multiErr{nil, nil}, context.Canceled) {
		t.Fatal("all-nil multiErr must return false")
	}
	if everyLeafIs(multiErr{}, context.Canceled) {
		t.Fatal("empty multiErr must return false")
	}
	if everyLeafIs(nil, context.Canceled) {
		t.Fatal("nil error must return false")
	}

	deadlineCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	wrappedDeadlineMixed := fmt.Errorf("run: %w", errors.Join(context.DeadlineExceeded, realErr))
	if spentWithTheBudget(deadlineCtx, wrappedDeadlineMixed) {
		t.Fatal("spentWithTheBudget must not forgive real error wrapped beside DeadlineExceeded")
	}
	if !spentWithTheBudget(deadlineCtx, fmt.Errorf("run: %w", context.DeadlineExceeded)) {
		t.Fatal("spentWithTheBudget should accept pure wrapped DeadlineExceeded")
	}
}

func TestAgentNilGuardAndRunCancellation(t *testing.T) {
	var nilAgent *Agent
	if err := nilAgent.Run(context.Background()); !errors.Is(err, errServerProtocol) {
		t.Fatalf("nilAgent.Run err = %v, want errServerProtocol", err)
	}
	a := &Agent{}
	if err := a.Run(nil); !errors.Is(err, errServerProtocol) {
		t.Fatalf("a.Run(nil) err = %v, want errServerProtocol", err)
	}
	if _, err := a.RunOnce(nil); !errors.Is(err, errServerProtocol) {
		t.Fatalf("a.RunOnce(nil) err = %v, want errServerProtocol", err)
	}
	if _, err := a.RunReservation(nil, "0195f000-0000-7000-8000-000000000001"); !errors.Is(err, errServerProtocol) {
		t.Fatalf("a.RunReservation(nil) err = %v, want errServerProtocol", err)
	}

	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agents/me/claim" {
			polls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	live := &Agent{base: srv.URL, pollWait: time.Second, client: srv.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- live.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for polls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("live.Run err = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("live.Run did not exit on context cancel")
	}
}

func TestAgentPostMalformedAndOversizedResponses(t *testing.T) {
	assignment := sampleAssignment()
	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "http-500",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
		{
			name: "unknown-field",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"schema_version":1,"assignment_version":3,"fencing_token":7,"accepted":true,"extra":1}`))
			},
		},
		{
			name: "trailing-json",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"schema_version":1,"assignment_version":3,"fencing_token":7,"accepted":true}{}`))
			},
		},
		{
			name: "oversized-body",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(bytes.Repeat([]byte(" "), maxHTTPResponse+64))
			},
		},
		{
			name: "stale-fencing-token",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{
					SchemaVersion:     protocol.Version,
					AssignmentVersion: assignment.AssignmentVersion,
					FencingToken:      assignment.FencingToken + 1,
					Accepted:          true,
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			a := &Agent{base: srv.URL, pollWait: time.Second, client: srv.Client()}
			if err := a.accept(context.Background(), assignment, "/v1/test", map[string]int{"x": 1}); !errors.Is(err, errServerProtocol) {
				t.Fatalf("%s: accept err = %v, want errServerProtocol", tc.name, err)
			}
		})
	}
}

func TestLogUploaderConcurrentWritesAndFlushRecovery(t *testing.T) {
	assignment := sampleAssignment()
	var (
		mu       sync.Mutex
		seqs     []int64
		failNext atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var chunk protocol.LogChunk
		if err := json.NewDecoder(r.Body).Decode(&chunk); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(chunk.DataBase64)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != chunk.SHA256 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if failNext.Load() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		seqs = append(seqs, chunk.Sequence)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{
			SchemaVersion:     protocol.Version,
			AssignmentVersion: assignment.AssignmentVersion,
			FencingToken:      assignment.FencingToken,
			Accepted:          true,
		})
	}))
	defer srv.Close()

	a := &Agent{base: srv.URL, pollWait: time.Second, client: srv.Client()}
	uploader := &logUploader{agent: a, ctx: context.Background(), assignment: assignment}
	stdoutW := &streamWriter{uploader: uploader, stream: "stdout", stepName: "build"}
	stderrW := &streamWriter{uploader: uploader, stream: "stderr", stepName: "build"}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		w := stdoutW
		if g%2 == 1 {
			w = stderrW
		}
		go func(id int, out *streamWriter) {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				if _, err := fmt.Fprintf(out, "worker=%d iter=%d\n", id, i); err != nil {
					t.Errorf("concurrent write failed: %v", err)
					return
				}
				_, _ = uploader.status()
			}
		}(g, w)
	}
	wg.Wait()

	seq, err := uploader.status()
	if err != nil || seq != 48 {
		t.Fatalf("after concurrent writes: seq=%d err=%v, want 48/nil", seq, err)
	}
	mu.Lock()
	for i, got := range seqs {
		if got != int64(i+1) {
			t.Fatalf("non-monotonic log sequence at %d: got %d, want %d", i, got, i+1)
		}
	}
	mu.Unlock()

	failNext.Store(true)
	if _, err := stdoutW.Write([]byte("final-chunk")); err == nil {
		t.Fatal("expected write error when server rejects chunk")
	}
	failNext.Store(false)
	uploader.flushGrace(context.Background())
	seq, err = uploader.status()
	if err != nil || seq != 49 {
		t.Fatalf("flushGrace recovery with 0 dropped: seq=%d err=%v, want 49/nil", seq, err)
	}

	failNext.Store(true)
	if _, err := stdoutW.Write([]byte("held-chunk")); err == nil {
		t.Fatal("expected held-chunk failure")
	}
	if _, err := stdoutW.Write([]byte("dropped-tail")); err == nil {
		t.Fatal("expected dropped-tail failure")
	}
	failNext.Store(false)
	uploader.flushGrace(context.Background())
	seq, err = uploader.status()
	if err == nil || seq != 50 {
		t.Fatalf("flushGrace with dropped tail: seq=%d err=%v, want seq=50 and sticky err", seq, err)
	}
}

func TestHeartbeatCancelYieldAndStaleFence(t *testing.T) {
	assignment := sampleAssignment()
	cases := []struct {
		name      string
		resp      protocol.HeartbeatResponse
		wantErr   bool
		wantAbort bool
	}{
		{
			name: "cancel-requested",
			resp: protocol.HeartbeatResponse{
				SchemaVersion:     protocol.Version,
				AssignmentVersion: assignment.AssignmentVersion,
				FencingToken:      assignment.FencingToken,
				Cancel:            true,
			},
			wantErr:   false,
			wantAbort: true,
		},
		{
			name: "yield-requested",
			resp: protocol.HeartbeatResponse{
				SchemaVersion:     protocol.Version,
				AssignmentVersion: assignment.AssignmentVersion,
				FencingToken:      assignment.FencingToken,
				Yield:             true,
			},
			wantErr:   false,
			wantAbort: true,
		},
		{
			name: "stale-fencing-token",
			resp: protocol.HeartbeatResponse{
				SchemaVersion:     protocol.Version,
				AssignmentVersion: assignment.AssignmentVersion,
				FencingToken:      assignment.FencingToken + 99,
			},
			wantErr:   true,
			wantAbort: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(tc.resp)
			}))
			defer srv.Close()

			a := &Agent{base: srv.URL, beat: 10 * time.Millisecond, client: srv.Client()}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			aborted := atomic.Bool{}
			err := a.heartbeat(ctx, assignment, func() {
				aborted.Store(true)
				cancel()
			})
			if tc.wantErr && err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if tc.wantAbort != aborted.Load() {
				t.Fatalf("%s: aborted=%v, want %v", tc.name, aborted.Load(), tc.wantAbort)
			}
		})
	}
}

func TestTerminalReceiptAndArtifactStreamBoundaries(t *testing.T) {
	assignment := sampleAssignment()
	t0 := time.Now().UTC()
	start := sampleHostFacts(t0)
	end := sampleHostFacts(t0.Add(-5 * time.Second))

	step := executor.StepResult{
		Name:         "test",
		StartedAt:    t0,
		EndedAt:      t0.Add(time.Second),
		Duration:     time.Second,
		ExitCode:     0,
		StdoutSHA256: strings.Repeat("0", 64),
		StderrSHA256: strings.Repeat("0", 64),
	}
	rNoSteps := terminalReceipt(assignment, executor.Result{}, start, end, 0, nil, nil, nil)
	if rNoSteps.Outcome != "failed" || rNoSteps.ErrorCode != "no_step_executed" || rNoSteps.EvidenceComplete {
		t.Fatalf("empty steps receipt = %+v", rNoSteps)
	}
	if rNoSteps.EndedAt.Before(rNoSteps.StartedAt) {
		t.Fatalf("ended_at %v must not precede started_at %v", rNoSteps.EndedAt, rNoSteps.StartedAt)
	}

	rArtifactErr := terminalReceipt(assignment, executor.Result{
		StartedAt: t0, EndedAt: t0.Add(time.Second), Duration: time.Second, Steps: []executor.StepResult{step},
	}, start, sampleHostFacts(t0.Add(2*time.Second)), 3, nil, nil, errors.New("upload failed"))
	if rArtifactErr.Outcome != "failed" || rArtifactErr.ErrorCode != "artifact_upload_error" || rArtifactErr.EvidenceComplete {
		t.Fatalf("artifact err receipt = %+v", rArtifactErr)
	}

	rCancelClean := terminalReceipt(assignment, executor.Result{
		StartedAt: t0, EndedAt: t0.Add(time.Second), Duration: time.Second, Cancelled: true, Steps: []executor.StepResult{step},
	}, start, sampleHostFacts(t0.Add(2*time.Second)), 1, fmt.Errorf("exec: %w", context.Canceled), context.Canceled, nil)
	if rCancelClean.Outcome != "cancelled" || rCancelClean.ErrorCode != "" || !rCancelClean.EvidenceComplete {
		t.Fatalf("clean cancel receipt = %+v", rCancelClean)
	}

	var chunks []protocol.ArtifactChunk
	collector := &artifactCollector{
		assignment: assignment,
		now:        func() time.Time { return t0 },
		send: func(ctx context.Context, chunk protocol.ArtifactChunk) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			chunks = append(chunks, chunk)
			return nil
		},
	}
	if _, err := collector.stream(context.Background(), "build", "out/empty.bin", bytes.NewReader(nil)); !errors.Is(err, errUnsafeArtifact) {
		t.Fatalf("empty artifact err = %v, want errUnsafeArtifact", err)
	}
	payload := bytes.Repeat([]byte("ra8"), 100)
	manifest, err := collector.stream(context.Background(), "build", "out/report.txt", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("stream valid artifact: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	if manifest.TotalBytes != int64(len(payload)) || manifest.SHA256 != hex.EncodeToString(wantSum[:]) || len(chunks) != 1 {
		t.Fatalf("unexpected manifest=%+v chunks=%d", manifest, len(chunks))
	}
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := collector.stream(cancelledCtx, "build", "out/report.txt", bytes.NewReader(payload)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled artifact stream err = %v, want context.Canceled", err)
	}
}

func FuzzAssignmentBudgetAndEveryLeaf(f *testing.F) {
	f.Add(int64(300_000), 60, true, false, "exec")
	f.Add(int64(0), 1, false, true, "")
	f.Add(int64(-1), 0, true, true, "step")
	f.Add(int64(500), 99999999, false, false, "wrap")

	base := sampleAssignment()
	f.Fuzz(func(t *testing.T, remainingMS int64, catalogSec int, withReal bool, cancelled bool, prefix string) {
		a := base
		a.RemainingMS = remainingMS
		budget, err := assignmentBudget(a, catalogSec)
		if err == nil && budget <= 0 {
			t.Fatalf("assignmentBudget returned non-positive budget %v without error", budget)
		}

		var errTree error = context.Canceled
		if withReal {
			errTree = fmt.Errorf("%s: %w", prefix, errors.Join(context.Canceled, errors.New("boom")))
		} else {
			errTree = fmt.Errorf("%s: %w", prefix, context.Canceled)
		}
		got := everyLeafIs(errTree, context.Canceled)
		if withReal && got {
			t.Fatalf("everyLeafIs falsely accepted mixed wrapped join for prefix=%q", prefix)
		}
		if !withReal && !got {
			t.Fatalf("everyLeafIs rejected pure wrapped cancel for prefix=%q", prefix)
		}
		_ = endedTheAttempt(executor.Result{Cancelled: cancelled}, errTree)
	})
}
