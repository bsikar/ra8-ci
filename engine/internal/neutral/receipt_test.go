// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package neutral

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubObserver struct {
	observe func(context.Context, store.NeutralChallenge) (Observation, error)
}

func (s stubObserver) ObserveNeutral(ctx context.Context, c store.NeutralChallenge) (Observation, error) {
	return s.observe(ctx, c)
}

func testChallenge(t *testing.T, issuedAt time.Time) store.NeutralChallenge {
	t.Helper()
	challengeID, err := store.NewID()
	if err != nil {
		t.Fatalf("new challenge id: %v", err)
	}
	leaseID, err := store.NewID()
	if err != nil {
		t.Fatalf("new lease id: %v", err)
	}
	profileHash := sha256.Sum256([]byte("fixture-profile-v1"))
	return store.NeutralChallenge{
		ID:              challengeID,
		Nonce:           strings.Repeat("ab", 32),
		BoardID:         "ek-ra8d2-01",
		Purpose:         "release",
		LeaseID:         leaseID,
		Generation:      7,
		SnapshotVersion: 19,
		AgentHighWater:  7,
		FixtureRevision: "rev-2026-12",
		ProfileSHA256:   hex.EncodeToString(profileHash[:]),
		RestorePolicy:   "power_cycle",
		IssuedAt:        issuedAt.UTC(),
		ExpiresAt:       issuedAt.UTC().Add(maxChallengeAge),
	}
}

func testObservation(c store.NeutralChallenge, observedAt time.Time) Observation {
	return Observation{
		ChallengeID:     c.ID,
		Nonce:           c.Nonce,
		BoardID:         c.BoardID,
		LeaseID:         c.LeaseID,
		Generation:      c.Generation,
		AgentHighWater:  c.AgentHighWater,
		FixtureRevision: c.FixtureRevision,
		ProfileSHA256:   c.ProfileSHA256,
		Neutral:         true,
		Evidence:        []byte(`{"swd_idle":true,"power_mw":0}`),
		ObservedAt:      observedAt.UTC(),
	}
}

func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

func signCustomReceipt(t *testing.T, keyID string, priv ed25519.PrivateKey, c store.NeutralChallenge, observedAt, signedAt time.Time) []byte {
	t.Helper()
	evidenceHash := sha256.Sum256([]byte(`{"swd_idle":true,"power_mw":0}`))
	payload := payloadFor(c, keyID, observedAt.UTC(), signedAt.UTC(), hex.EncodeToString(evidenceHash[:]))
	toSign, err := signedBytes(payload)
	if err != nil {
		t.Fatalf("signedBytes: %v", err)
	}
	raw, err := json.Marshal(neutralReceipt{
		Payload:   payload,
		Signature: ed25519.Sign(priv, toSign),
	})
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}
	return raw
}

func TestClockSkewBoundsSanity(t *testing.T) {
	if maxClockSkew <= 0 || maxClockSkew >= maxChallengeAge {
		t.Fatalf("maxClockSkew (%s) must be positive and strictly less than maxChallengeAge (%s)", maxClockSkew, maxChallengeAge)
	}
}

func TestValidateChallengeClockSkew(t *testing.T) {
	issuedAt := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	c := testChallenge(t, issuedAt)

	tests := []struct {
		name    string
		now     time.Time
		wantErr error
	}{
		{name: "exact issued_at", now: issuedAt},
		{name: "skew -178ms passes", now: issuedAt.Add(-178 * time.Millisecond)},
		{name: "skew -1.5s passes", now: issuedAt.Add(-1500 * time.Millisecond)},
		{name: "skew -2s boundary passes", now: issuedAt.Add(-maxClockSkew)},
		{name: "skew +1.5s passes", now: issuedAt.Add(1500 * time.Millisecond)},
		{name: "skew -2s-1ns fails", now: issuedAt.Add(-maxClockSkew - time.Nanosecond), wantErr: errExpired},
		{name: "skew -3s fails", now: issuedAt.Add(-3 * time.Second), wantErr: errExpired},
		{name: "just before expires_at passes", now: c.ExpiresAt.Add(-time.Millisecond)},
		{name: "exact expires_at fails", now: c.ExpiresAt, wantErr: errExpired},
		{name: "after expires_at fails", now: c.ExpiresAt.Add(time.Second), wantErr: errExpired},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateChallenge(c, tc.now)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("validateChallenge(..., %s) = %v, want %v", tc.now.Format(time.RFC3339Nano), err, tc.wantErr)
			}
		})
	}
}

func TestValidObservationClockSkew(t *testing.T) {
	issuedAt := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	c := testChallenge(t, issuedAt)

	tests := []struct {
		name       string
		observedAt time.Time
		now        time.Time
		want       bool
	}{
		{
			name:       "skew -178ms passes",
			observedAt: issuedAt.Add(-178 * time.Millisecond),
			now:        issuedAt.Add(-100 * time.Millisecond),
			want:       true,
		},
		{
			name:       "skew -1.5s passes",
			observedAt: issuedAt.Add(-1500 * time.Millisecond),
			now:        issuedAt.Add(-1400 * time.Millisecond),
			want:       true,
		},
		{
			name:       "skew -2s boundary passes",
			observedAt: issuedAt.Add(-maxClockSkew),
			now:        issuedAt.Add(-maxClockSkew),
			want:       true,
		},
		{
			name:       "skew +1.5s passes",
			observedAt: issuedAt.Add(1500 * time.Millisecond),
			now:        issuedAt.Add(1600 * time.Millisecond),
			want:       true,
		},
		{
			name:       "skew -2s-1ns fails",
			observedAt: issuedAt.Add(-maxClockSkew - time.Nanosecond),
			now:        issuedAt,
			want:       false,
		},
		{
			name:       "skew -3s fails",
			observedAt: issuedAt.Add(-3 * time.Second),
			now:        issuedAt,
			want:       false,
		},
		{
			name:       "observed after now fails",
			observedAt: issuedAt.Add(2 * time.Second),
			now:        issuedAt.Add(time.Second),
			want:       false,
		},
		{
			name:       "observation older than maxObservationAge fails",
			observedAt: issuedAt,
			now:        issuedAt.Add(maxObservationAge + time.Millisecond),
			want:       false,
		},
		{
			name:       "observed at expires_at fails",
			observedAt: c.ExpiresAt,
			now:        c.ExpiresAt.Add(time.Second),
			want:       false,
		},
		{
			name:       "observed after expires_at fails",
			observedAt: c.ExpiresAt.Add(time.Second),
			now:        c.ExpiresAt.Add(2 * time.Second),
			want:       false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			obs := testObservation(c, tc.observedAt)
			if got := validObservation(c, obs, tc.now); got != tc.want {
				t.Fatalf("validObservation(..., observedAt=%s, now=%s) = %v, want %v",
					tc.observedAt.Format(time.RFC3339Nano), tc.now.Format(time.RFC3339Nano), got, tc.want)
			}
		})
	}
}

func TestProduceAndVerifyNeutralReceiptClockSkew(t *testing.T) {
	issuedAt := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	c := testChallenge(t, issuedAt)
	pub, priv := testKeyPair(t)
	keyID := "board-agent-01"

	tests := []struct {
		name           string
		producerSkew   time.Duration
		verifierSkew   time.Duration
		observeOffset  time.Duration
		wantProduceErr error
		wantVerifyErr  error
	}{
		{
			name:         "no skew passes",
			producerSkew: 0,
			verifierSkew: 0,
		},
		{
			name:         "producer behind by -178ms passes",
			producerSkew: -178 * time.Millisecond,
			verifierSkew: 50 * time.Millisecond,
		},
		{
			name:         "producer behind by -1.5s passes",
			producerSkew: -1500 * time.Millisecond,
			verifierSkew: 100 * time.Millisecond,
		},
		{
			name:         "producer behind by exact -2s passes",
			producerSkew: -maxClockSkew,
			verifierSkew: 0,
		},
		{
			name:         "producer ahead of verifier by +1.5s passes",
			producerSkew: 1500 * time.Millisecond,
			verifierSkew: 0,
		},
		{
			name:         "producer ahead of verifier by exact +2s passes",
			producerSkew: maxClockSkew,
			verifierSkew: 0,
		},
		{
			name:           "producer behind by -3s fails at produce",
			producerSkew:   -3 * time.Second,
			verifierSkew:   0,
			wantProduceErr: errExpired,
		},
		{
			name:          "verifier behind by -3s fails at verify",
			producerSkew:  0,
			verifierSkew:  -3 * time.Second,
			wantVerifyErr: errExpired,
		},
		{
			name:          "producer ahead of verifier by +3s fails at verify",
			producerSkew:  3 * time.Second,
			verifierSkew:  0,
			wantVerifyErr: errInvalidReceipt,
		},
		{
			name:          "producer ahead by +2s+1ms fails at verify",
			producerSkew:  maxClockSkew + time.Millisecond,
			verifierSkew:  0,
			wantVerifyErr: errInvalidReceipt,
		},
		{
			name:           "truly expired challenge at producer fails",
			producerSkew:   maxChallengeAge + time.Second,
			verifierSkew:   0,
			wantProduceErr: errExpired,
		},
		{
			name:          "truly expired challenge at verifier fails",
			producerSkew:  time.Second,
			verifierSkew:  maxChallengeAge + time.Second,
			wantVerifyErr: errExpired,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pNow := issuedAt.Add(tc.producerSkew)
			obsAt := pNow.Add(tc.observeOffset)
			producer, err := NewProducer(keyID, priv, stubObserver{
				observe: func(_ context.Context, chal store.NeutralChallenge) (Observation, error) {
					return testObservation(chal, obsAt), nil
				},
			}, func() time.Time { return pNow })
			if err != nil {
				t.Fatalf("NewProducer: %v", err)
			}

			raw, err := producer.ProduceNeutralReceipt(context.Background(), c)
			if !errors.Is(err, tc.wantProduceErr) {
				t.Fatalf("ProduceNeutralReceipt error = %v, want %v", err, tc.wantProduceErr)
			}
			if tc.wantProduceErr != nil {
				return
			}

			vNow := issuedAt.Add(tc.verifierSkew)
			verifier, err := newVerifier(map[string]ed25519.PublicKey{keyID: pub}, func() time.Time { return vNow })
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			err = verifier.VerifyNeutralReceipt(context.Background(), c, raw)
			if !errors.Is(err, tc.wantVerifyErr) {
				t.Fatalf("VerifyNeutralReceipt error = %v, want %v", err, tc.wantVerifyErr)
			}
		})
	}
}

func TestVerifyNeutralReceiptBoundaryValidation(t *testing.T) {
	issuedAt := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	c := testChallenge(t, issuedAt)
	pub, priv := testKeyPair(t)
	keyID := "board-agent-01"

	tests := []struct {
		name       string
		observedAt time.Time
		signedAt   time.Time
		vNow       time.Time
		wantErr    error
	}{
		{
			name:       "observed and signed at -178ms passes",
			observedAt: issuedAt.Add(-178 * time.Millisecond),
			signedAt:   issuedAt.Add(-100 * time.Millisecond),
			vNow:       issuedAt,
		},
		{
			name:       "observed and signed at -1.5s passes",
			observedAt: issuedAt.Add(-1500 * time.Millisecond),
			signedAt:   issuedAt.Add(-1400 * time.Millisecond),
			vNow:       issuedAt,
		},
		{
			name:       "observed and signed at -2s boundary passes",
			observedAt: issuedAt.Add(-maxClockSkew),
			signedAt:   issuedAt.Add(-maxClockSkew),
			vNow:       issuedAt,
		},
		{
			name:       "observed at -3s fails with ErrInvalidReceipt",
			observedAt: issuedAt.Add(-3 * time.Second),
			signedAt:   issuedAt,
			vNow:       issuedAt,
			wantErr:    errInvalidReceipt,
		},
		{
			name:       "observed at -2s-1ns fails with ErrInvalidReceipt",
			observedAt: issuedAt.Add(-maxClockSkew - time.Nanosecond),
			signedAt:   issuedAt,
			vNow:       issuedAt,
			wantErr:    errInvalidReceipt,
		},
		{
			name:       "signed at -3s fails with ErrInvalidReceipt",
			observedAt: issuedAt.Add(-3 * time.Second),
			signedAt:   issuedAt.Add(-3 * time.Second),
			vNow:       issuedAt,
			wantErr:    errInvalidReceipt,
		},
		{
			name:       "signed +1.5s ahead of verifier now passes",
			observedAt: issuedAt.Add(1400 * time.Millisecond),
			signedAt:   issuedAt.Add(1500 * time.Millisecond),
			vNow:       issuedAt,
		},
		{
			name:       "signed +3s ahead of verifier now fails with ErrInvalidReceipt",
			observedAt: issuedAt.Add(2900 * time.Millisecond),
			signedAt:   issuedAt.Add(3 * time.Second),
			vNow:       issuedAt,
			wantErr:    errInvalidReceipt,
		},
		{
			name:       "signed at expires_at fails even when within +maxClockSkew of verifier now",
			observedAt: c.ExpiresAt.Add(-time.Second),
			signedAt:   c.ExpiresAt,
			vNow:       c.ExpiresAt.Add(-500 * time.Millisecond),
			wantErr:    errInvalidReceipt,
		},
		{
			name:       "signed after expires_at fails even when within +maxClockSkew of verifier now",
			observedAt: c.ExpiresAt.Add(-500 * time.Millisecond),
			signedAt:   c.ExpiresAt.Add(time.Second),
			vNow:       c.ExpiresAt.Add(-500 * time.Millisecond),
			wantErr:    errInvalidReceipt,
		},
		{
			name:       "verifier now after expires_at fails with ErrExpired",
			observedAt: c.ExpiresAt.Add(-2 * time.Second),
			signedAt:   c.ExpiresAt.Add(-time.Second),
			vNow:       c.ExpiresAt.Add(time.Second),
			wantErr:    errExpired,
		},
		{
			name:       "stale observation older than maxObservationAge fails",
			observedAt: issuedAt,
			signedAt:   issuedAt.Add(maxObservationAge + time.Millisecond),
			vNow:       issuedAt.Add(maxObservationAge + time.Millisecond),
			wantErr:    errInvalidReceipt,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := signCustomReceipt(t, keyID, priv, c, tc.observedAt, tc.signedAt)
			verifier, err := newVerifier(map[string]ed25519.PublicKey{keyID: pub}, func() time.Time { return tc.vNow })
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			err = verifier.VerifyNeutralReceipt(context.Background(), c, raw)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyNeutralReceipt error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
