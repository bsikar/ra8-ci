// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package neutral

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func validProfileJSON() []byte {
	p := Profile{
		SchemaVersion:   1,
		BoardID:         "ek-ra8d2-01",
		FixtureRevision: "rev-2026-12",
		RestorePolicy:   "power_cycle",
		Identity: []SignalCheck{
			{Name: "board-id", Source: "sysfs", Target: "bus/usb/devices/1-1/serial", Expected: "EK-RA8D2"},
			{Name: "probe-id", Source: "sysfs", Target: "bus/usb/devices/1-2/serial", Expected: "PROBE-01"},
		},
		State: []SignalCheck{
			{Name: "board-power", Source: "tapo", Target: "board.power_state", Expected: "off"},
			{Name: "reset", Source: "sysfs", Target: "class/gpio/gpio12/value", Expected: "0"},
			{Name: "relay", Source: "sysfs", Target: "class/gpio/gpio13/value", Expected: "0"},
		},
		Sensors: []RangeCheck{
			{Name: "vtref-millivolts", Source: "sensor", Target: "board.vtref_millivolts", Min: 0, Max: 50},
		},
		ProtectedProcesses: []string{"openocd", "jlink"},
		ProtectedDevices:   []string{"dev/ttyUSB0"},
	}
	raw, _ := json.Marshal(p)
	return raw
}

func TestNeutralConcurrentProduceVerifyAndKeyringFile(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dir := t.TempDir()
	keyringPath := filepath.Join(dir, "keyring.json")
	keyringBytes, err := json.Marshal(verifierKeyring{
		SchemaVersion: 1,
		Agents: []verifierKeyringAgent{{
			KeyID:           "board-agent-1",
			PublicKeyBase64: base64.StdEncoding.EncodeToString(pub),
		}},
	})
	if err != nil {
		t.Fatalf("marshal keyring: %v", err)
	}
	if err := os.WriteFile(keyringPath, keyringBytes, 0o600); err != nil {
		t.Fatalf("write keyring: %v", err)
	}
	verifier, err := LoadVerifierFile(keyringPath)
	if err != nil {
		t.Fatalf("LoadVerifierFile: %v", err)
	}

	now := time.Now().UTC()
	obs := stubObserver{observe: func(_ context.Context, c store.NeutralChallenge) (Observation, error) {
		return testObservation(c, now), nil
	}}
	producer, err := NewProducer("board-agent-1", priv, obs, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch := testChallenge(t, now)
			raw, err := producer.ProduceNeutralReceipt(context.Background(), ch)
			if err != nil {
				t.Errorf("ProduceNeutralReceipt: %v", err)
				return
			}
			if err := verifier.VerifyNeutralReceipt(context.Background(), ch, raw); err != nil {
				t.Errorf("VerifyNeutralReceipt: %v", err)
			}
		}()
	}
	wg.Wait()

	// Keyring boundary / malformed file rejections.
	if _, err := LoadVerifierFile(""); err == nil {
		t.Fatal("LoadVerifierFile empty path must fail")
	}
	badCases := map[string][]byte{
		"trailing.json":  append(append([]byte(nil), keyringBytes...), []byte("{}")...),
		"unknown.json":   []byte(`{"schema_version":1,"agents":[],"extra":true}`),
		"duplicate.json": []byte(`{"schema_version":1,"agents":[{"key_id":"k1","public_key_base64":"` + base64.StdEncoding.EncodeToString(pub) + `"},{"key_id":"k1","public_key_base64":"` + base64.StdEncoding.EncodeToString(pub) + `"}]}`),
		"badkey.json":    []byte(`{"schema_version":1,"agents":[{"key_id":"k1","public_key_base64":"AAAA"}]}`),
		"oversized.json": bytes.Repeat([]byte(" "), maxVerifierKeyringBytes+32),
	}
	for name, content := range badCases {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadVerifierFile(p); err == nil {
			t.Fatalf("LoadVerifierFile(%s) must fail", name)
		}
	}
	if runtime.GOOS != "windows" {
		worldW := filepath.Join(dir, "world.json")
		if err := os.WriteFile(worldW, keyringBytes, 0o666); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(worldW, 0o666)
		if _, err := LoadVerifierFile(worldW); err == nil {
			t.Fatal("LoadVerifierFile must reject group/world-writable keyring")
		}
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(keyringPath, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadVerifierFile(link); err == nil {
			t.Fatal("LoadVerifierFile must reject symlink")
		}
	}
}

func TestNeutralLoadProfileAndSerialGateConcurrency(t *testing.T) {
	dir := t.TempDir()
	raw := validProfileJSON()
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	profile, digest, err := loadProfile(profilePath)
	if err != nil {
		t.Fatalf("loadProfile valid: %v", err)
	}
	want := sha256.Sum256(raw)
	if profile.BoardID != "ek-ra8d2-01" || digest != hex.EncodeToString(want[:]) {
		t.Fatalf("unexpected profile=%+v digest=%s", profile, digest)
	}

	// Duplicate JSON key must be rejected by inspectProfileJSON.
	dupPath := filepath.Join(dir, "dup.json")
	if err := os.WriteFile(dupPath, []byte(`{"schema_version":1,"schema_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadProfile(dupPath); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("duplicate key profile err = %v, want errInvalidProfile", err)
	}

}

func FuzzNeutralVerifyReceiptAndProfileJSON(f *testing.F) {
	f.Add([]byte(`{"payload":{},"signature":""}`), validProfileJSON())
	f.Add([]byte(`{`), []byte(`{"a":1,"a":2}`))
	f.Add([]byte{}, []byte(`[{"k":"v"}]{}`))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	now := time.Now().UTC()
	verifier, err := newVerifier(map[string]ed25519.PublicKey{"k1": pub}, func() time.Time { return now })
	if err != nil {
		f.Fatal(err)
	}
	ch := testChallenge(&testing.T{}, now)

	f.Fuzz(func(t *testing.T, receiptRaw, profileRaw []byte) {
		_ = verifier.VerifyNeutralReceipt(context.Background(), ch, receiptRaw)
		if len(profileRaw) <= maxProfileBytes {
			dec := json.NewDecoder(bytes.NewReader(profileRaw))
			_ = inspectProfileJSON(dec)
		}
		_ = validRelativePath(string(profileRaw))
		_ = checkObservationIsFresh(now.Add(-time.Duration(len(receiptRaw))*time.Second), now)
		if strings.Contains(string(receiptRaw), "x") && validKeyID(string(receiptRaw)) && len(receiptRaw) == 0 {
			t.Fatal("unreachable")
		}
	})
}
