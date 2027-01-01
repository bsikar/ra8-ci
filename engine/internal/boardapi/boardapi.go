// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package boardapi holds the board API's wire messages. The plane
// (internal/server) decodes them and its client (internal/boardclient) encodes
// them, from this one definition, so a field renamed on one side fails to
// compile on the other instead of failing at runtime.
package boardapi

import (
	"encoding/json"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// TakeRequest is the request payload to take or queue for a board (POST /v1/boards/{board_id}/take).
type TakeRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	RequestID       string `json:"request_id"`
	LeaseID         string `json:"lease_id"`
	Class           string `json:"class"`
	Why             string `json:"why"`
	DurationSeconds int64  `json:"duration_seconds"`
	RestorePolicy   string `json:"restore_policy,omitempty"`
}

// VersionRequest is the request payload to cancel a queued waiter (POST /v1/boards/{board_id}/waiters/{waiter_id}/cancel).
type VersionRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
}

// LeaseCommandRequest is the request payload to checkpoint a yielding lease (POST /v1/boards/{board_id}/checkpoint).
type LeaseCommandRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	LeaseID         string `json:"lease_id"`
	Generation      uint64 `json:"generation"`
}

// FreeRequest is the request payload to free an active lease (POST /v1/boards/{board_id}/leases/{lease_id}/free).
type FreeRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	Generation      uint64 `json:"generation"`
	ChallengeID     string `json:"challenge_id"`
	Receipt         []byte `json:"receipt"`
	RestorePolicy   string `json:"restore_policy,omitempty"`
}

// ExtendRequest is the request payload to extend a lease's expiry (POST /v1/boards/{board_id}/leases/{lease_id}/extend).
type ExtendRequest struct {
	ExpectedVersion uint64    `json:"expected_version"`
	Generation      uint64    `json:"generation"`
	NewExpiry       time.Time `json:"new_expiry,omitempty"`
	DurationSeconds int64     `json:"duration_seconds,omitempty"`
	Why             string    `json:"why,omitempty"`
}

// ChallengeRequest is the request payload to issue a neutral challenge (POST /v1/boards/{board_id}/neutral-challenge).
type ChallengeRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	Purpose         string `json:"purpose"`
	RestorePolicy   string `json:"restore_policy,omitempty"`
}

// AckRequest is the request payload to acknowledge a granted lease (POST /v1/boards/{board_id}/agent/ack).
type AckRequest struct {
	ExpectedVersion     uint64 `json:"expected_version"`
	Generation          uint64 `json:"generation"`
	InstalledGeneration uint64 `json:"installed_generation"`
	LeaseID             string `json:"lease_id"`
}

// ObserveRequest is the request payload to report observed agent generation (POST /v1/boards/{board_id}/agent/observe).
type ObserveRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	HighWater       uint64 `json:"high_water"`
}

// ReasonRequest is the request payload to report agent unavailability or quarantine a board (POST /v1/boards/{board_id}/agent/unavailable, POST /v1/boards/{board_id}/quarantine).
type ReasonRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	Why             string `json:"why"`
}

// RecoveryStartRequest is the request payload to start board recovery (POST /v1/boards/{board_id}/recovery/start).
type RecoveryStartRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	PlanID          string `json:"plan_id"`
	Why             string `json:"why"`
}

// RecoveryCompleteRequest is the request payload to complete board recovery (POST /v1/boards/{board_id}/recovery/complete).
type RecoveryCompleteRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	ChallengeID     string `json:"challenge_id"`
	Receipt         []byte `json:"receipt"`
}

// HeartbeatRequest is the request payload to report lease heartbeat (POST /v1/boards/{board_id}/leases/{lease_id}/heartbeat).
type HeartbeatRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	Generation      uint64 `json:"generation"`
}

// CompleteHILAttemptRequest is the request payload to complete a HIL attempt (POST /v1/boards/{board_id}/hil-attempts/{attempt_id}/complete).
type CompleteHILAttemptRequest struct {
	LeaseID          string          `json:"lease_id"`
	Generation       uint64          `json:"generation"`
	Result           string          `json:"result"`
	ChildExitCode    *int            `json:"child_exit_code,omitempty"`
	HitDeadline      bool            `json:"hit_deadline"`
	EvidenceComplete bool            `json:"evidence_complete"`
	Reason           string          `json:"reason,omitempty"`
	Steps            []store.HILStep `json:"steps"`
}

// ClaimHILAttemptRequest is the request payload to claim the next HIL attempt (POST /v1/boards/{board_id}/hil-attempts/claim).
type ClaimHILAttemptRequest struct {
	LeaseID      string          `json:"lease_id"`
	Host         string          `json:"host"`
	HostCores    int             `json:"host_cores"`
	HostRAMBytes int64           `json:"host_ram_bytes"`
	HostLoad     float64         `json:"host_load"`
	HostFacts    json.RawMessage `json:"host_facts"`
}

// HILHistoryRequest is the request payload to query HIL observation history (POST /v1/boards/{board_id}/hil-observations).
type HILHistoryRequest struct {
	TaskName string `json:"task_name"`
}

// SegmentBeginRequest is the request payload to begin a board segment (POST /v1/boards/{board_id}/segments/begin).
type SegmentBeginRequest struct {
	ExpectedVersion   uint64 `json:"expected_version"`
	LeaseID           string `json:"lease_id"`
	Generation        uint64 `json:"generation"`
	AttemptID         string `json:"attempt_id"`
	Key               string `json:"key"`
	BoundMilliseconds int64  `json:"bound_milliseconds"`
	RecoveryMarginMS  int64  `json:"recovery_margin_ms"`
}

// SegmentFinishRequest is the request payload to finish a board segment (POST /v1/boards/{board_id}/segments/{segment_id}/finish).
type SegmentFinishRequest struct {
	LeaseID    string `json:"lease_id"`
	Generation uint64 `json:"generation"`
	AttemptID  string `json:"attempt_id"`
	Outcome    string `json:"outcome"`
}

// YieldRequest is the request payload to request a board yield (POST /v1/boards/{board_id}/yield).
type YieldRequest struct {
	ExpectedVersion uint64 `json:"expected_version"`
	WaiterID        string `json:"waiter_id"`
}

// TelemetryFrameRequest is the ingest payload for publishing one read-only
// VCOM/telemetry frame to a board's SSE tee (POST /v1/boards/{board_id}/telemetry).
type TelemetryFrameRequest struct {
	Channel    string `json:"channel,omitempty"`
	Encoding   string `json:"encoding,omitempty"`
	Data       string `json:"data"`
	Generation uint64 `json:"generation,omitempty"`
	LeaseID    string `json:"lease_id,omitempty"`
}
