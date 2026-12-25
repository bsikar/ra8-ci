// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package neutral

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type w23ConstObserver struct {
	obs Observation
	err error
}

func (o w23ConstObserver) ObserveNeutral(_ context.Context, _ store.NeutralChallenge) (Observation, error) {
	return o.obs, o.err
}

func TestNeutralProfileValidationAndReceiptEdgesW23(t *testing.T) {
	// validRelativePath edges.
	for _, bad := range []string{"", "/abs/path", ".", "..", "../up", "a/../b", "a//b", "a/./b", "bad path", "bad;path"} {
		if validRelativePath(bad) {
			t.Fatalf("validRelativePath(%q) = true, want false", bad)
		}
	}
	if !validRelativePath("gpio/reset-0") {
		t.Fatal("validRelativePath(gpio/reset-0) = false")
	}

	// validKeyID, validBoardID, validHex edges.
	if validKeyID("") || validKeyID("bad/key") || validKeyID(strings.Repeat("a", 65)) || !validKeyID("key_1.2-a") {
		t.Fatal("validKeyID mismatch")
	}
	if validBoardID("") || validBoardID("bad board") || validBoardID(strings.Repeat("b", 129)) || !validBoardID("ek-ra8d2_01") {
		t.Fatal("validBoardID mismatch")
	}
	if validHex("ABCD", 4) || validHex("zzzz", 4) || validHex("ab", 4) || !validHex("deadbeef", 8) {
		t.Fatal("validHex mismatch")
	}

	// inspectProfileJSON & expectProfileJSONEOF edges.
	if err := inspectProfileJSON(json.NewDecoder(bytes.NewReader([]byte(`{"a":1,"a":2}`)))); err == nil {
		t.Fatal("duplicate key must fail inspectProfileJSON")
	}
	if err := inspectProfileJSON(json.NewDecoder(bytes.NewReader([]byte(`[1,{"k":"v"}]`)))); err != nil {
		t.Fatalf("valid JSON array failed inspectProfileJSON: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(`{} trailing`)))
	if err := inspectProfileJSON(dec); err != nil {
		t.Fatalf("first object failed: %v", err)
	}
	if err := expectProfileJSONEOF(dec); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("trailing token expectProfileJSONEOF = %v", err)
	}

	// loadProfile error cases: missing, dir, empty, duplicate JSON key, trailing garbage, unknown field, invalid profile.
	dir := t.TempDir()
	if _, _, err := loadProfile(filepath.Join(dir, "missing.json")); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("missing profile err = %v", err)
	}
	if _, _, err := loadProfile(dir); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("dir profile err = %v", err)
	}
	for name, body := range map[string]string{
		"empty.json":      "",
		"dup.json":        `{"schema_version":1,"schema_version":1}`,
		"trailing.json":   `{"schema_version":1} {}`,
		"unknown.json":    `{"schema_version":1,"bogus":true}`,
		"incomplete.json": `{"schema_version":1,"board_id":"ek-ra8d2-01"}`,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, _, err := loadProfile(p); !errors.Is(err, errInvalidProfile) {
			t.Fatalf("loadProfile(%s) = %v, want errInvalidProfile", name, err)
		}
	}

	// validateProfile matrix.
	baseProf := Profile{
		SchemaVersion:   profileVersion,
		BoardID:         "ek-ra8d2-01",
		FixtureRevision: "rev-1",
		RestorePolicy:   "reset",
		Identity: []SignalCheck{
			{Name: "board-id", Source: "sysfs", Target: "board/id", Expected: "ek-ra8d2-01"},
			{Name: "probe-id", Source: "sysfs", Target: "probe/id", Expected: "p1"},
		},
		State: []SignalCheck{
			{Name: "board-power", Source: "tapo", Target: "board.power_state", Expected: "off"},
			{Name: "reset", Source: "sysfs", Target: "gpio/reset", Expected: "1"},
			{Name: "relay", Source: "sysfs", Target: "gpio/relay", Expected: "open"},
		},
		Sensors: []RangeCheck{
			{Name: "vtref-millivolts", Source: "sensor", Target: "board.vtref_millivolts", Min: 0, Max: 500},
		},
		ProtectedProcesses: []string{"my-tool"},
		ProtectedDevices:   []string{"ttyUSB0"},
	}
	if err := validateProfile(baseProf); err != nil {
		t.Fatalf("validateProfile(valid) = %v", err)
	}

	mutateProfile := func(fn func(*Profile)) Profile {
		cp := baseProf
		cp.Identity = append([]SignalCheck(nil), baseProf.Identity...)
		cp.State = append([]SignalCheck(nil), baseProf.State...)
		cp.Sensors = append([]RangeCheck(nil), baseProf.Sensors...)
		cp.ProtectedDevices = append([]string(nil), baseProf.ProtectedDevices...)
		cp.ProtectedProcesses = append([]string(nil), baseProf.ProtectedProcesses...)
		fn(&cp)
		return cp
	}
	badProfiles := []Profile{
		mutateProfile(func(p *Profile) { p.SchemaVersion = 99 }),
		mutateProfile(func(p *Profile) { p.Identity[0].Name = "other" }),
		mutateProfile(func(p *Profile) { p.State[0].Source = "tapo"; p.State[0].Target = "wrong.target" }),
		mutateProfile(func(p *Profile) { p.State[0].Source = "exec" }),
		mutateProfile(func(p *Profile) { p.Sensors[0].Name = "other-sensor" }),
		mutateProfile(func(p *Profile) { p.Sensors[0].Min = math.NaN() }),
		mutateProfile(func(p *Profile) { p.Sensors[0].Min = 600; p.Sensors[0].Max = 100 }),
		mutateProfile(func(p *Profile) { p.ProtectedDevices = []string{"ttyUSB0", "ttyUSB0"} }),
		mutateProfile(func(p *Profile) { p.ProtectedProcesses = []string{"Tool", "tool"} }),
	}
	for i, bp := range badProfiles {
		if err := validateProfile(bp); !errors.Is(err, errInvalidProfile) {
			t.Fatalf("badProfiles[%d] = %v, want errInvalidProfile", i, err)
		}
	}

	// NewProducer, ProduceNeutralReceipt, newVerifier, VerifyNeutralReceipt, validateChallenge edge cases.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	if _, err := NewProducer("", priv, w23ConstObserver{}, nowFn); err == nil {
		t.Fatal("empty keyID must fail NewProducer")
	}
	if _, err := NewProducer("k1", ed25519.PrivateKey("short"), w23ConstObserver{}, nowFn); err == nil {
		t.Fatal("short private key must fail NewProducer")
	}
	var typedNilObs *w23ConstObserver
	if _, err := NewProducer("k1", priv, typedNilObs, nowFn); err == nil {
		t.Fatal("typed-nil observer must fail NewProducer")
	}
	if _, err := newVerifier(nil, nowFn); err == nil {
		t.Fatal("empty verifier keyring must fail")
	}
	if _, err := newVerifier(map[string]ed25519.PublicKey{"bad/id": pub}, nowFn); err == nil {
		t.Fatal("invalid verifier keyID must fail")
	}
	if _, err := newVerifier(map[string]ed25519.PublicKey{"k1": ed25519.PublicKey("short")}, nowFn); err == nil {
		t.Fatal("short verifier pubkey must fail")
	}

	cid, _ := store.NewID()
	lid, _ := store.NewID()
	chal := store.NeutralChallenge{
		ID:              cid,
		Nonce:           strings.Repeat("c", 64),
		BoardID:         "ek-ra8d2-01",
		Purpose:         "release",
		LeaseID:         lid,
		Generation:      2,
		SnapshotVersion: 3,
		AgentHighWater:  2,
		FixtureRevision: "rev-1",
		ProfileSHA256:   strings.Repeat("d", 64),
		RestorePolicy:   "reset",
		IssuedAt:        now.Add(-5 * time.Second),
		ExpiresAt:       now.Add(-5 * time.Second).Add(maxChallengeAge),
	}
	if err := validateChallenge(chal, now); err != nil {
		t.Fatalf("validateChallenge(valid) = %v", err)
	}
	expiredChal := chal
	expiredChal.ExpiresAt = now.Add(-time.Second)
	expiredChal.IssuedAt = now.Add(-maxChallengeAge)
	if err := validateChallenge(expiredChal, now); !errors.Is(err, errExpired) {
		t.Fatalf("expired challenge = %v, want errExpired", err)
	}
	badRecChal := chal
	badRecChal.Purpose = "recovery"
	badRecChal.RecoveryPlanID = "not-a-uuid"
	if err := validateChallenge(badRecChal, now); !errors.Is(err, errInvalidChallenge) {
		t.Fatalf("bad recovery challenge = %v", err)
	}

	obs := Observation{
		ChallengeID: chal.ID, Nonce: chal.Nonce, BoardID: chal.BoardID, LeaseID: chal.LeaseID,
		Generation: chal.Generation, AgentHighWater: chal.AgentHighWater,
		FixtureRevision: chal.FixtureRevision, ProfileSHA256: chal.ProfileSHA256,
		Neutral: true, Evidence: []byte(`{"ok":true}`), ObservedAt: now.Add(-time.Second),
	}
	prod, err := NewProducer("k1", priv, w23ConstObserver{obs: obs}, nowFn)
	if err != nil {
		t.Fatalf("NewProducer valid: %v", err)
	}
	ver, err := newVerifier(map[string]ed25519.PublicKey{"k1": pub}, nowFn)
	if err != nil {
		t.Fatalf("newVerifier valid: %v", err)
	}

	if _, err := (*Producer)(nil).ProduceNeutralReceipt(context.Background(), chal); err == nil {
		t.Fatal("nil producer must fail")
	}
	errProd, err := NewProducer("k1", priv, w23ConstObserver{err: errors.New("observer failed")}, nowFn)
	if err != nil {
		t.Fatalf("NewProducer errProd: %v", err)
	}
	if _, err := errProd.ProduceNeutralReceipt(context.Background(), chal); err == nil {
		t.Fatal("observer error produce must fail")
	}
	if err := (*Verifier)(nil).VerifyNeutralReceipt(context.Background(), chal, nil); err == nil {
		t.Fatal("nil verifier must fail")
	}

	// 8-goroutine -race stress on Produce + Verify + validateProfile.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rcpt, err := prod.ProduceNeutralReceipt(context.Background(), chal)
			if err != nil {
				t.Errorf("worker %d produce: %v", id, err)
				return
			}
			if err := ver.VerifyNeutralReceipt(context.Background(), chal, rcpt); err != nil {
				t.Errorf("worker %d verify: %v", id, err)
			}
			if err := validateProfile(baseProf); err != nil {
				t.Errorf("worker %d validateProfile: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzNeutralProfileAndReceiptW23(f *testing.F) {
	f.Add("gpio/reset-0", "key_1", "ek-ra8d2-01", "deadbeef", `{"a":1}`)
	f.Add("../escape", "bad/key", "bad board", "ZZZZ", `{"a":1,"a":2}`)
	f.Add("", "", "", "", `not-json`)

	f.Fuzz(func(t *testing.T, rel, keyID, boardID, hexStr, rawJSON string) {
		if len(rel) > 256 || len(keyID) > 128 || len(boardID) > 256 || len(hexStr) > 128 || len(rawJSON) > 1024 {
			return
		}
		_ = validRelativePath(rel)
		_ = validKeyID(keyID)
		_ = validBoardID(boardID)
		_ = validHex(hexStr, len(hexStr))
		dec := json.NewDecoder(bytes.NewReader([]byte(rawJSON)))
		if err := inspectProfileJSON(dec); err == nil {
			_ = expectProfileJSONEOF(dec)
		}
	})
}
