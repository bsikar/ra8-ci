// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardapi_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsikar/ra8ci/internal/boardapi"
)

type goldenCase struct {
	name      string
	newTarget func() any
}

var goldenCases = []goldenCase{
	{name: "AcknowledgeGrant", newTarget: func() any { return new(boardapi.AckRequest) }},
	{name: "BeginSegment", newTarget: func() any { return new(boardapi.SegmentBeginRequest) }},
	{name: "Cancel", newTarget: func() any { return new(boardapi.VersionRequest) }},
	{name: "Checkpoint", newTarget: func() any { return new(boardapi.LeaseCommandRequest) }},
	{name: "ClaimNextHILAttempt", newTarget: func() any { return new(boardapi.ClaimHILAttemptRequest) }},
	{name: "CompleteHILAttempt", newTarget: func() any { return new(boardapi.CompleteHILAttemptRequest) }},
	{name: "Extend", newTarget: func() any { return new(boardapi.ExtendRequest) }},
	{name: "FinishRecovery", newTarget: func() any { return new(boardapi.RecoveryCompleteRequest) }},
	{name: "FinishSegment", newTarget: func() any { return new(boardapi.SegmentFinishRequest) }},
	{name: "Free", newTarget: func() any { return new(boardapi.FreeRequest) }},
	{name: "Heartbeat", newTarget: func() any { return new(boardapi.HeartbeatRequest) }},
	{name: "HILObservations", newTarget: func() any { return new(boardapi.HILHistoryRequest) }},
	{name: "ObserveAgentGeneration", newTarget: func() any { return new(boardapi.ObserveRequest) }},
	{name: "RequestTake", newTarget: func() any { return new(boardapi.TakeRequest) }},
	{name: "StartRecovery", newTarget: func() any { return new(boardapi.RecoveryStartRequest) }},
}

func decodeStrict(t *testing.T, raw []byte, target any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		t.Fatalf("strict decode failed: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after single JSON document, got %v", err)
	}
}

func TestGoldenBodiesStrictDecodeAndRoundtrip(t *testing.T) {
	for _, tc := range goldenCases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join("..", "boardclient", "testdata", "bodies", tc.name+".golden")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden file %s: %v", path, err)
			}
			parts := bytes.SplitN(data, []byte("\n"), 2)
			if len(parts) != 2 {
				t.Fatalf("malformed golden file %s: missing newline header delimiter", path)
			}
			wantBody := parts[1]
			target := tc.newTarget()
			decodeStrict(t, wantBody, target)

			gotBody, err := json.Marshal(target)
			if err != nil {
				t.Fatalf("json.Marshal failed: %v", err)
			}
			if !bytes.Equal(gotBody, wantBody) {
				t.Fatalf("roundtrip mismatch for %s:\n got:  %s\n want: %s", tc.name, string(gotBody), string(wantBody))
			}
		})
	}
}

func TestDisallowUnknownFieldsRejectsExtra(t *testing.T) {
	extra := []byte(`{"expected_version":1,"unexpected_field":"surprise"}`)
	dec := json.NewDecoder(bytes.NewReader(extra))
	dec.DisallowUnknownFields()
	var req boardapi.VersionRequest
	if err := dec.Decode(&req); err == nil {
		t.Fatalf("expected error for unknown field, got nil")
	}
}

func TestServerOnlyTypesStrictDecodeAndRoundtrip(t *testing.T) {
	cases := []struct {
		name      string
		rawJSON   string
		newTarget func() any
	}{
		{
			name:      "ChallengeRequest",
			rawJSON:   `{"expected_version":1,"purpose":"release"}`,
			newTarget: func() any { return new(boardapi.ChallengeRequest) },
		},
		{
			name:      "ReasonRequest",
			rawJSON:   `{"expected_version":2,"why":"maintenance"}`,
			newTarget: func() any { return new(boardapi.ReasonRequest) },
		},
		{
			name:      "YieldRequest",
			rawJSON:   `{"expected_version":3,"waiter_id":"01928000-0000-7000-8000-000000000001"}`,
			newTarget: func() any { return new(boardapi.YieldRequest) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := []byte(tc.rawJSON)
			target := tc.newTarget()
			decodeStrict(t, want, target)
			got, err := json.Marshal(target)
			if err != nil {
				t.Fatalf("marshal failed: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("roundtrip mismatch:\n got:  %s\n want: %s", string(got), string(want))
			}
		})
	}
}
