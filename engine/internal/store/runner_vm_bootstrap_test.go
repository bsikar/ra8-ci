// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"strings"
	"testing"
	"time"
)

func TestValidRunnerVMBootstrapEvidenceDuration(t *testing.T) {
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	evid, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sha := strings.Repeat("a", 64)
	base := RunnerVMBootstrapEvidence{
		ReservationID:      id,
		InstanceID:         "9021",
		CommitSHA:          strings.Repeat("b", 40),
		GuestOS:            "windows",
		GuestArchitecture:  "amd64",
		ServiceAccount:     "Administrator",
		RunnerBinarySHA256: sha,
		AgentBinarySHA256:  sha,
		ReadinessSHA256:    sha,
		JITConfigSHA256:    sha,
		JITConfigExpiresAt: now.Add(30 * time.Minute),
		EvidenceID:         evid,
		StartedAt:          now.Add(-9 * time.Minute),
		CompletedAt:        now,
		PreparedAt:         now,
	}
	if !validRunnerVMBootstrapEvidence(base, now) {
		t.Fatal("expected 9m Windows bootstrap duration to be accepted")
	}
	tooLong := base
	tooLong.StartedAt = now.Add(-16 * time.Minute)
	if validRunnerVMBootstrapEvidence(tooLong, now) {
		t.Fatal("expected 16m bootstrap duration above 15m cap to be rejected")
	}
}
