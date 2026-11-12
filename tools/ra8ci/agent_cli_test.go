// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/agent"
	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/protocol"
	"github.com/bsikar/ra8ci/internal/source"
)

const (
	cliReservationID = "01994d50-1234-7abc-8abc-0123456789ad"
	cliOtherReservID = "01994d50-1234-7abc-8abc-0123456789ae"
	cliAssignmentID  = "01994d50-1234-7abc-8abc-0123456789ab"
	cliAttemptID     = "01994d50-1234-7abc-8abc-0123456789ac"
)

func TestAgentArgumentParsingRefusesInvalidReservationFlags(t *testing.T) {
	for _, arguments := range [][]string{
		{"--reservation"},
		{"--reservation", ""},
		{"--reservation", "not-a-uuid"},
		{"--reservation", strings.ToUpper(cliReservationID)},
		{"--reservation", "01994d50-1234-4abc-8abc-0123456789ad"},
		{"--reservation", cliReservationID, "extra"},
		{"--unknown", cliReservationID},
	} {
		if status := dispatch(t, "agent", arguments...); status != 2 {
			t.Fatalf("agent %q answered %d; want exit 2 usage refusal", arguments, status)
		}
	}
}

func TestReservationExitStatusKeepsOutcomesDistinct(t *testing.T) {
	accepted := func(outcome string, code int) agent.ReservationOutcome {
		return agent.ReservationOutcome{
			TaskName: "assert-casts", Outcome: outcome, ExitCode: code,
			TimedOut: outcome == "timed_out", Cancelled: outcome == "cancelled",
			ReceiptAccepted: true, EvidenceComplete: true,
		}
	}
	incomplete := accepted("failed", 0)
	incomplete.EvidenceComplete = false
	for _, tc := range []struct {
		name    string
		outcome agent.ReservationOutcome
		err     error
		want    int
	}{
		{"clean pass", accepted("succeeded", 0), nil, 0},
		{"task failure even when child exited 3", accepted("failed", 3), nil, 1},
		{"task timed out", accepted("timed_out", 0), nil, 124},
		{"task cancelled", accepted("cancelled", 0), nil, 130},
		{"no matching assignment", agent.ReservationOutcome{}, agent.ErrNoReservationAssignment, 3},
		{"unsafe mismatched assignment", agent.ReservationOutcome{}, agent.ErrUnsafeAssignment, 3},
		{"incomplete evidence", incomplete, nil, 3},
		{"receipt rejected", agent.ReservationOutcome{TaskName: "assert-casts", Outcome: "succeeded"}, errors.New("409 conflict"), 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if got := reservationExitStatus(tc.outcome, tc.err, &stderr); got != tc.want {
				t.Fatalf("status = %d, want %d (stderr=%q)", got, tc.want, stderr.String())
			}
		})
	}
}

func cliCheckout(t *testing.T, body string) (string, source.Result) {
	t.Helper()
	gitBinary, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(gitBinary))
	root := t.TempDir()
	path := filepath.Join(root, "tests", "agent_fixture.c")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	snapshot, err := source.Snapshot(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return root, snapshot
}

func agentTLSPlaneHandler(grant *protocol.Assignment, mu *sync.Mutex, claims *int, receipt *protocol.TerminalReceipt) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/agents/me/claim":
			var req protocol.ClaimRequest
			if err := protocol.DecodeStrict(r.Body, &req); err != nil || req.Validate() != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			*claims++
			first := *claims == 1
			mu.Unlock()
			if !first || grant == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_ = json.NewEncoder(w).Encode(grant)
		case grant != nil && (r.URL.Path == "/v1/assignments/"+grant.AssignmentID+"/ack" || strings.HasSuffix(r.URL.Path, "/logs")):
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{
				SchemaVersion: protocol.Version, AssignmentVersion: grant.AssignmentVersion,
				FencingToken: grant.FencingToken, Accepted: true,
			})
		case grant != nil && r.URL.Path == "/v1/agents/me/heartbeat":
			_ = json.NewEncoder(w).Encode(protocol.HeartbeatResponse{
				SchemaVersion: protocol.Version, AssignmentVersion: grant.AssignmentVersion,
				FencingToken: grant.FencingToken,
			})
		case grant != nil && r.URL.Path == "/v1/attempts/"+grant.AttemptID+"/result":
			var got protocol.TerminalReceipt
			if err := protocol.DecodeStrict(r.Body, &got); err != nil || got.Validate() != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			*receipt = got
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{
				SchemaVersion: protocol.Version, AssignmentVersion: grant.AssignmentVersion,
				FencingToken: grant.FencingToken, Accepted: true,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func startAgentTLSPlane(t *testing.T, root string, grant *protocol.Assignment) (*int, *protocol.TerminalReceipt) {
	t.Helper()
	material := mintReportMaterial(t)
	var mu sync.Mutex
	claims := 0
	var receipt protocol.TerminalReceipt
	server := httptest.NewUnstartedServer(agentTLSPlaneHandler(grant, &mu, &claims, &receipt))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.serverIdentity},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    material.clientPool,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Setenv(envServerURL, server.URL)
	t.Setenv(envServerCA, material.caPath)
	t.Setenv(roleRunnerAgent.certEnv, material.certPath)
	t.Setenv(roleRunnerAgent.keyEnv, material.keyPath)
	t.Setenv(envAgentRoot, root)
	return &claims, &receipt
}

func cliGrant(t *testing.T, snapshot source.Result, reservationID string) *protocol.Assignment {
	t.Helper()
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.Assignment{
		SchemaVersion:     protocol.Version,
		AssignmentID:      cliAssignmentID,
		AttemptID:         cliAttemptID,
		AssignmentVersion: 1,
		FencingToken:      1,
		ReservationID:     reservationID,
		Task:              protocol.TaskRef{Name: "assert-casts", Version: 1},
		CatalogSHA256:     cat.Digest(),
		Source: protocol.SourceRef{
			Algorithm:      source.Algorithm,
			Commit:         snapshot.RootCommit,
			SnapshotSHA256: snapshot.Digest,
		},
		DeadlineAt:  time.Now().UTC().Add(time.Hour),
		RemainingMS: 60000,
	}
}

func TestAgentOneShotCLICleanPassTaskFailureAndRefusal(t *testing.T) {
	t.Run("clean pass exits 0 after one claim", func(t *testing.T) {
		root, snapshot := cliCheckout(t, "TEST_ASSERT_EQ(actual, expected);\n")
		claims, receipt := startAgentTLSPlane(t, root, cliGrant(t, snapshot, cliReservationID))
		_, complained, status := throughTheFrontDoor(t, []string{"agent", "--reservation", cliReservationID})
		if status != 0 || *claims != 1 || receipt.Outcome != "succeeded" {
			t.Fatalf("status=%d claims=%d outcome=%q stderr=%q", status, *claims, receipt.Outcome, complained)
		}
	})

	t.Run("task failure files receipt and exits 1", func(t *testing.T) {
		root, snapshot := cliCheckout(t, "TEST_ASSERT_EQ((uint32_t)actual, (uint32_t)expected);\n")
		claims, receipt := startAgentTLSPlane(t, root, cliGrant(t, snapshot, cliReservationID))
		_, complained, status := throughTheFrontDoor(t, []string{"agent", "--reservation", cliReservationID})
		if status != 1 || *claims != 1 || receipt.Outcome != "failed" {
			t.Fatalf("status=%d claims=%d outcome=%q stderr=%q", status, *claims, receipt.Outcome, complained)
		}
	})

	t.Run("mismatched reservation grant exits 3 without filing receipt", func(t *testing.T) {
		root, snapshot := cliCheckout(t, "TEST_ASSERT_EQ(actual, expected);\n")
		claims, receipt := startAgentTLSPlane(t, root, cliGrant(t, snapshot, cliOtherReservID))
		_, complained, status := throughTheFrontDoor(t, []string{"agent", "--reservation", cliReservationID})
		if status != 3 || *claims != 1 || receipt.Outcome != "" {
			t.Fatalf("status=%d claims=%d outcome=%q stderr=%q", status, *claims, receipt.Outcome, complained)
		}
	})

	t.Run("no matching assignment exits 3 without polling again", func(t *testing.T) {
		root, _ := cliCheckout(t, "TEST_ASSERT_EQ(actual, expected);\n")
		claims, _ := startAgentTLSPlane(t, root, nil)
		_, complained, status := throughTheFrontDoor(t, []string{"agent", "--reservation", cliReservationID})
		if status != 3 || *claims != 1 {
			t.Fatalf("status=%d claims=%d stderr=%q", status, *claims, complained)
		}
	})
}
