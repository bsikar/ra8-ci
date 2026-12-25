// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package runclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/correlate"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func newTestRunClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	return &Client{base: parsed, http: srv.Client()}
}

func TestRunClientConcurrentLifecycleAndCancellation(t *testing.T) {
	runID := "0195f000-0000-7000-8000-000000000010"
	attemptID := "0195f000-0000-7000-8000-000000000011"
	eventID := "0195f000-0000-7000-8000-000000000012"
	now := time.Now().UTC()
	payload := []byte("hello-ra8-ci\n")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cid := r.Header.Get(correlate.Header); cid != "" {
			w.Header().Set(correlate.Header, cid)
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/runs":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(Receipt{ID: runID, State: "queued"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID:
			_ = json.NewEncoder(w).Encode(store.Run{ID: runID, State: "running"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/runs/"+runID+"/cancel":
			_ = json.NewEncoder(w).Encode(store.Run{ID: runID, State: "running", CancelRequestedAt: &now})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID+"/events":
			_ = json.NewEncoder(w).Encode(store.RunEventPage{
				RunID: runID,
				Events: []store.RunEvent{{
					Sequence:   1,
					ID:         eventID,
					Kind:       "run_created",
					Data:       json.RawMessage(`{"ok":true}`),
					HappenedAt: now,
				}},
				NextAfter: 1,
				HasMore:   false,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID+"/logs":
			_ = json.NewEncoder(w).Encode(store.LogPage{
				AttemptID: attemptID,
				Chunks: []store.LogRecord{{
					Sequence:          1,
					Stream:            "stdout",
					StepName:          "build",
					MonotonicOffsetNS: 1000,
					SHA256:            sumHex,
					DataBase64:        base64.StdEncoding.EncodeToString(payload),
				}},
				NextAfter: 1,
				HasMore:   false,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestRunClient(t, srv)
	defer client.Close()

	pinnedCtx, err := withCorrelationID(context.Background(), "req-runclient-race-1")
	if err != nil {
		t.Fatalf("withCorrelationID: %v", err)
	}
	if got := correlationIDFrom(pinnedCtx); got != "req-runclient-race-1" {
		t.Fatalf("correlationIDFrom = %q", got)
	}
	if _, err := withCorrelationID(context.Background(), "bad id\r\n"); !errors.Is(err, errInvalidCorrelationID) {
		t.Fatalf("invalid correlation err = %v, want errInvalidCorrelationID", err)
	}

	req := SubmitRequest{
		Trigger:       "manual",
		CatalogDigest: strings.Repeat("a", 64),
		Tasks:         []Task{{Key: "t1", Name: "unit"}},
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.Submit(pinnedCtx, "idem-key-1", req); err != nil {
				t.Errorf("Submit: %v", err)
			}
			if _, err := client.Get(pinnedCtx, runID); err != nil {
				t.Errorf("Get: %v", err)
			}
			if _, err := client.Cancel(pinnedCtx, runID); err != nil {
				t.Errorf("Cancel: %v", err)
			}
			if _, err := client.Events(pinnedCtx, runID, 0, 10); err != nil {
				t.Errorf("Events: %v", err)
			}
			page, err := client.Logs(pinnedCtx, runID, attemptID, 0, 4)
			if err != nil || len(page.Chunks) != 1 || !bytes.Equal(page.Chunks[0].Data, payload) {
				t.Errorf("Logs: page=%+v err=%v", page, err)
			}
		}()
	}
	wg.Wait()

	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer slow.Close()
	slowClient := newTestRunClient(t, slow)
	cancelCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := slowClient.Get(cancelCtx, runID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow Get err = %v, want context.DeadlineExceeded", err)
	}
}

func TestRunClientMalformedResponsesAndBoundaryValidation(t *testing.T) {
	runID := "0195f000-0000-7000-8000-000000000020"
	attemptID := "0195f000-0000-7000-8000-000000000021"
	otherID := "0195f000-0000-7000-8000-000000000022"
	now := time.Now().UTC()

	var nilClient *Client
	if _, err := nilClient.Get(context.Background(), runID); err == nil {
		t.Fatal("nilClient.Get must fail")
	}
	if _, err := nilClient.Submit(context.Background(), "bad key", SubmitRequest{Tasks: []Task{{Key: "k"}}}); err == nil {
		t.Fatal("Submit with whitespace idempotency key must fail")
	}
	if _, err := nilClient.Submit(context.Background(), "valid", SubmitRequest{}); err == nil {
		t.Fatal("Submit with 0 tasks must fail")
	}
	if _, err := nilClient.Events(context.Background(), runID, -1, 1); err == nil {
		t.Fatal("Events with negative after must fail")
	}
	if _, err := nilClient.Logs(context.Background(), runID, attemptID, 0, store.MaxLogPageSize+1); err == nil {
		t.Fatal("Logs with oversized limit must fail")
	}

	cases := []struct {
		name string
		body string
		code int
		call func(*Client) error
	}{
		{
			name: "http-500-correlation",
			code: http.StatusInternalServerError,
			body: `{"correlation_id":"srv-thread-42"}`,
			call: func(c *Client) error {
				_, err := c.Get(context.Background(), runID)
				if err == nil || !strings.Contains(err.Error(), "srv-thread-42") {
					t.Fatalf("expected correlation in err, got %v", err)
				}
				return err
			},
		},
		{
			name: "unknown-field",
			code: http.StatusOK,
			body: `{"id":"` + runID + `","state":"running","bogus":1}`,
			call: func(c *Client) error { _, err := c.Get(context.Background(), runID); return err },
		},
		{
			name: "trailing-json",
			code: http.StatusOK,
			body: `{"id":"` + runID + `","state":"running"}{"extra":true}`,
			call: func(c *Client) error { _, err := c.Get(context.Background(), runID); return err },
		},
		{
			name: "oversized-body",
			code: http.StatusOK,
			body: strings.Repeat(" ", maxResponseBytes+64),
			call: func(c *Client) error { _, err := c.Get(context.Background(), runID); return err },
		},
		{
			name: "wrong-run-id",
			code: http.StatusOK,
			body: `{"id":"` + otherID + `","state":"running"}`,
			call: func(c *Client) error { _, err := c.Get(context.Background(), runID); return err },
		},
		{
			name: "unknown-run-state",
			code: http.StatusOK,
			body: `{"id":"` + runID + `","state":"alien_state"}`,
			call: func(c *Client) error { _, err := c.Get(context.Background(), runID); return err },
		},
		{
			name: "cancel-missing-stamp-nonterminal",
			code: http.StatusOK,
			body: `{"id":"` + runID + `","state":"running"}`,
			call: func(c *Client) error { _, err := c.Cancel(context.Background(), runID); return err },
		},
		{
			name: "events-non-object-data",
			code: http.StatusOK,
			body: `{"run_id":"` + runID + `","events":[{"sequence":1,"id":"` + otherID + `","kind":"x","data":"not-an-obj","happened_at":"` + now.Format(time.RFC3339) + `"}],"next_after":1,"has_more":false}`,
			call: func(c *Client) error { _, err := c.Events(context.Background(), runID, 0, 5); return err },
		},
		{
			name: "logs-digest-mismatch",
			code: http.StatusOK,
			body: `{"attempt_id":"` + attemptID + `","chunks":[{"sequence":1,"stream":"stdout","step_name":"s","monotonic_offset_ns":1,"sha256":"` + strings.Repeat("0", 64) + `","data_base64":"` + base64.StdEncoding.EncodeToString([]byte("abc")) + `"}],"next_after":1,"has_more":false}`,
			call: func(c *Client) error { _, err := c.Logs(context.Background(), runID, attemptID, 0, 4); return err },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			if err := tc.call(newTestRunClient(t, srv)); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func FuzzRunClientValidation(f *testing.F) {
	f.Add("idem-1", "0195f000-0000-7000-8000-000000000010", "queued")
	f.Add("bad key", "not-a-uuid", "unknown")
	f.Add(strings.Repeat("x", 300), "", strings.Repeat("s", 100))

	f.Fuzz(func(t *testing.T, key, id, state string) {
		ok := validIdempotencyKey(key)
		if ok && (len(key) == 0 || len(key) > 256 || strings.TrimSpace(key) != key) {
			t.Fatalf("validIdempotencyKey accepted invalid key %q", key)
		}
		err := checkSubmitReceipt(Receipt{ID: id, State: state})
		if err == nil && (!store.ValidID(id) || !store.KnownRunState(state)) {
			t.Fatalf("checkSubmitReceipt accepted invalid receipt id=%q state=%q", id, state)
		}
		err = checkAnsweredRun(store.Run{ID: id, State: state}, id)
		if err == nil && (!store.ValidID(id) || !store.KnownRunState(state)) {
			t.Fatalf("checkAnsweredRun accepted invalid run id=%q state=%q", id, state)
		}
		if b := boundedForError(state); len(b) > 67 {
			t.Fatalf("boundedForError exceeded max len: %d", len(b))
		}
	})
}
