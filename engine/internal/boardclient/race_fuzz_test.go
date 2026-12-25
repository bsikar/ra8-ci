// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func newTestBoardClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	return &Client{base: parsed, http: srv.Client(), poll: 5 * time.Millisecond}
}

func activeSnapshot(boardID, reqID, leaseID string, gen uint64, phase board.Phase) board.Snapshot {
	now := time.Now().UTC()
	return board.Snapshot{
		BoardID:        boardID,
		Phase:          phase,
		Generation:     gen,
		AgentHighWater: gen,
		Version:        gen + 1,
		NextSequence:   2,
		Lease: &board.Lease{
			ID:                leaseID,
			WaiterID:          reqID,
			Holder:            "agent-1",
			Class:             board.ClassCI,
			Reason:            "hil-test",
			Generation:        gen,
			GrantedAt:         now.Add(-time.Minute),
			ExpiresAt:         now.Add(9 * time.Minute),
			RequestedDuration: 10 * time.Minute,
			DeadlineVersion:   1,
		},
	}
}

func TestBoardClientConcurrentStatusPollAckAndCancel(t *testing.T) {
	boardID := "ek-ra8d2-01"
	reqID := "0195f000-0000-7000-8000-000000000030"
	leaseID := "0195f000-0000-7000-8000-000000000031"
	var ackConflicts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+boardID:
			_ = json.NewEncoder(w).Encode(activeSnapshot(boardID, reqID, leaseID, 5, board.Active))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/agent/ack":
			if ackConflicts.Add(1) == 1 {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"conflict","detail":"version mismatch","retryable":true}`))
				return
			}
			_ = json.NewEncoder(w).Encode(commandResponse{
				Snapshot: activeSnapshot(boardID, reqID, leaseID, 5, board.Active),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/agent/observe":
			_ = json.NewEncoder(w).Encode(commandResponse{
				Snapshot: activeSnapshot(boardID, reqID, leaseID, 5, board.Active),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestBoardClient(t, srv)
	defer client.CloseIdleConnections()

	ticket := Ticket{BoardID: boardID, RequestID: reqID, LeaseID: leaseID, Class: board.ClassCI, Why: "hil", Duration: time.Minute}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.Status(context.Background(), boardID); err != nil {
				t.Errorf("Status: %v", err)
			}
			tok, err := client.WaitForGrant(context.Background(), ticket)
			if err != nil || tok.Generation != 5 {
				t.Errorf("WaitForGrant: tok=%+v err=%v", tok, err)
			}
			if _, err := client.AcknowledgeGrant(context.Background(), tok); err != nil {
				t.Errorf("AcknowledgeGrant: %v", err)
			}
			if _, err := client.ObserveAgentGeneration(context.Background(), boardID, 5); err != nil {
				t.Errorf("ObserveAgentGeneration: %v", err)
			}
		}()
	}
	wg.Wait()

	cancelCtx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	tok := LeaseToken{BoardID: boardID, RequestID: reqID, LeaseID: leaseID, Generation: 5, ExpiresAt: time.Now().Add(time.Minute)}
	if _, err := client.WaitForYieldRequest(cancelCtx, tok); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitForYieldRequest cancel err = %v, want DeadlineExceeded", err)
	}
}

func TestBoardClientMalformedResponsesAndRecoveryGuardrails(t *testing.T) {
	boardID := "ek-ra8d2-02"
	reqID := "0195f000-0000-7000-8000-000000000040"
	leaseID := "0195f000-0000-7000-8000-000000000041"

	var nilClient *Client
	if _, err := nilClient.Status(context.Background(), boardID); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilClient.Status err = %v, want ErrInvalidConfig", err)
	}
	if _, err := nilClient.FinishRecovery(context.Background(), boardID, nil); !errors.Is(err, ErrNeutralUnavailable) {
		t.Fatalf("FinishRecovery nil producer err = %v, want ErrNeutralUnavailable", err)
	}
	if _, err := nilClient.RequestTake(context.Background(), "../escape", board.ClassCI, "why", time.Minute); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("RequestTake bad boardID err = %v, want ErrInvalidRequest", err)
	}
	if _, err := nilClient.AcknowledgeGrant(nil, LeaseToken{BoardID: boardID, RequestID: reqID, LeaseID: leaseID, Generation: 1}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("AcknowledgeGrant nil ctx err = %v, want ErrInvalidRequest", err)
	}

	cases := []struct {
		name string
		code int
		hdr  string
		body string
		want error
	}{
		{
			name: "oversized-body",
			code: http.StatusOK,
			body: strings.Repeat(" ", maxResponseBytes+64),
			want: ErrInvalidRequest,
		},
		{
			name: "unknown-field",
			code: http.StatusOK,
			body: `{"BoardID":"` + boardID + `","Phase":"ready","Bogus":1}`,
			want: ErrInvalidRequest,
		},
		{
			name: "trailing-json",
			code: http.StatusOK,
			body: `{"BoardID":"` + boardID + `","Phase":"ready"}{}`,
			want: ErrInvalidRequest,
		},
		{
			name: "board-id-mismatch",
			code: http.StatusOK,
			body: `{"BoardID":"other-board","Phase":"ready"}`,
			want: ErrInvalidRequest,
		},
		{
			name: "http-404-with-correlation",
			code: http.StatusNotFound,
			hdr:  "corr-404-abc",
			body: `{"code":"not_found","detail":"missing"}`,
			want: errNotFound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.hdr != "" {
					w.Header().Set(correlationHeader, tc.hdr)
				}
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := newTestBoardClient(t, srv).Status(context.Background(), boardID)
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.want)
			}
			if tc.hdr != "" && !strings.Contains(err.Error(), tc.hdr) {
				t.Fatalf("%s: expected correlation %q in %q", tc.name, tc.hdr, err.Error())
			}
		})
	}

	srvQuarantined := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(board.Snapshot{BoardID: boardID, Phase: board.Quarantined})
	}))
	defer srvQuarantined.Close()
	ticket := Ticket{BoardID: boardID, RequestID: reqID, LeaseID: leaseID}
	if _, err := newTestBoardClient(t, srvQuarantined).WaitForGrant(context.Background(), ticket); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("quarantined WaitForGrant err = %v, want errRecoveryRequired", err)
	}
}

func FuzzBoardClientValidationAndChallenge(f *testing.F) {
	f.Add("ek-ra8d2", "corr-123", "release", "0195f000-0000-7000-8000-000000000041", uint64(2), uint64(3))
	f.Add("../bad", "bad\r\nid", "recovery", "", uint64(0), uint64(0))
	f.Add(strings.Repeat("a", 200), "", "other", "bad-id", uint64(1), uint64(1))

	f.Fuzz(func(t *testing.T, boardID, corr, purpose, leaseID string, gen, highWater uint64) {
		ok := validBoardID(boardID)
		if ok && (boardID == "" || len(boardID) > 128 || strings.Contains(boardID, "/")) {
			t.Fatalf("validBoardID accepted invalid ID %q", boardID)
		}
		_ = servedCorrelationID(corr, corr)
		ch := store.NeutralChallenge{
			Purpose:        purpose,
			LeaseID:        leaseID,
			Generation:     gen,
			AgentHighWater: highWater,
			RestorePolicy:  "hard-reset",
		}
		_ = checkChallengeContext(ch)
		he := &httpError{Status: 409, Code: "conflict", Detail: boardID, CorrelationID: corr}
		if he.Error() == "" {
			t.Fatal("httpError.Error() returned empty string")
		}
	})
}
