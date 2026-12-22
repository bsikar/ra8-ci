// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidPostBootIdleTimeoutBounds(t *testing.T) {
	if DefaultPostBootIdleTimeout != 2*time.Minute {
		t.Fatalf("DefaultPostBootIdleTimeout = %s, want 2m", DefaultPostBootIdleTimeout)
	}
	for _, valid := range []time.Duration{MinPostBootIdleTimeout, DefaultPostBootIdleTimeout, MaxPostBootIdleTimeout} {
		if !ValidPostBootIdleTimeout(valid) {
			t.Fatalf("ValidPostBootIdleTimeout(%s) = false, want true", valid)
		}
	}
	for _, invalid := range []time.Duration{0, -time.Second, MinPostBootIdleTimeout - time.Millisecond, MaxPostBootIdleTimeout + time.Millisecond} {
		if ValidPostBootIdleTimeout(invalid) {
			t.Fatalf("ValidPostBootIdleTimeout(%s) = true, want false", invalid)
		}
	}
}

func TestValidRunnerVMBootstrapEvidencePostBootIdleTimeout(t *testing.T) {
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
	ev := RunnerVMBootstrapEvidence{
		ReservationID:       id,
		InstanceID:          "9020",
		CommitSHA:           strings.Repeat("b", 40),
		GuestOS:             "linux",
		GuestArchitecture:   "amd64",
		ServiceAccount:      "ra8ci",
		RunnerBinarySHA256:  sha,
		AgentBinarySHA256:   sha,
		ReadinessSHA256:     sha,
		JITConfigSHA256:     sha,
		JITConfigExpiresAt:  now.Add(30 * time.Minute),
		EvidenceID:          evid,
		StartedAt:           now.Add(-30 * time.Second),
		CompletedAt:         now,
		PreparedAt:          now,
		PostBootIdleTimeout: DefaultPostBootIdleTimeout,
	}
	if !validRunnerVMBootstrapEvidence(ev, now) {
		t.Fatal("validRunnerVMBootstrapEvidence rejected valid PostBootIdleTimeout")
	}
	ev.PostBootIdleTimeout = MinPostBootIdleTimeout - time.Second
	if validRunnerVMBootstrapEvidence(ev, now) {
		t.Fatal("validRunnerVMBootstrapEvidence accepted PostBootIdleTimeout below minimum")
	}
}

func TestListActiveUnclaimedRunnerVMsValidation(t *testing.T) {
	var nilStore *Store
	if _, err := nilStore.ListActiveUnclaimedRunnerVMs(context.Background(), "bsikar/ra8-firmware", 5); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil store err = %v, want ErrInvalid", err)
	}
	s := &Store{}
	if _, err := s.ListActiveUnclaimedRunnerVMs(context.Background(), "bsikar/ra8-firmware", 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid scaleSetID err = %v, want ErrInvalid", err)
	}
	if _, err := s.ListActiveUnclaimedRunnerVMs(context.Background(), strings.Repeat("a", 513), 5); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized repo err = %v, want ErrInvalid", err)
	}
}
