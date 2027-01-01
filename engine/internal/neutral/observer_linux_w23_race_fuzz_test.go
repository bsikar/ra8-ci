//go:build linux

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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type w23StubInspector struct {
	err error
}

func (s w23StubInspector) CheckIdle(_ context.Context, _, _ []string) error {
	return s.err
}

func w23ValidProfile(boardID string) Profile {
	return Profile{
		SchemaVersion:   profileVersion,
		BoardID:         boardID,
		FixtureRevision: "rev-w23",
		RestorePolicy:   "reset-and-verify",
		Identity: []SignalCheck{
			{Name: "board-id", Source: "sysfs", Target: "board/id", Expected: boardID},
			{Name: "probe-id", Source: "sysfs", Target: "probe/id", Expected: "probe-01"},
		},
		State: []SignalCheck{
			{Name: "board-power", Source: "tapo", Target: "board.power_state", Expected: "off"},
			{Name: "reset", Source: "sysfs", Target: "gpio/reset", Expected: "1"},
			{Name: "relay", Source: "sysfs", Target: "gpio/relay", Expected: "open"},
		},
		Sensors: []RangeCheck{
			{Name: "vtref-millivolts", Source: "sensor", Target: "board.vtref_millivolts", Min: 0, Max: 500},
		},
		ProtectedProcesses: []string{"custom-flasher-tool-longname"},
		ProtectedDevices:   []string{"null"},
	}
}

func w23WriteProfileFile(t *testing.T, prof Profile) (string, string) {
	t.Helper()
	raw, err := json.Marshal(prof)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	sum := sha256.Sum256(raw)
	return path, hex.EncodeToString(sum[:])
}

func w23ValidChallenge(boardID, profileSHA string, now time.Time) store.NeutralChallenge {
	cid, _ := store.NewID()
	lid, _ := store.NewID()
	return store.NeutralChallenge{
		ID:              cid,
		Nonce:           strings.Repeat("a", 64),
		BoardID:         boardID,
		Purpose:         "release",
		LeaseID:         lid,
		Generation:      4,
		SnapshotVersion: 5,
		AgentHighWater:  4,
		FixtureRevision: "rev-w23",
		ProfileSHA256:   profileSHA,
		RestorePolicy:   "reset-and-verify",
		IssuedAt:        now.Add(-5 * time.Second),
		ExpiresAt:       now.Add(-5 * time.Second).Add(maxChallengeAge),
	}
}

func TestNeutralLinuxObserverAndSysfsReaderW23(t *testing.T) {
	boardID := "ek-ra8d2-01"
	prof := w23ValidProfile(boardID)
	profPath, profSHA := w23WriteProfileFile(t, prof)

	sysRoot := t.TempDir()
	writeSys := func(rel, content string) {
		t.Helper()
		full := filepath.Join(sysRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir sysfs %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write sysfs %s: %v", rel, err)
		}
	}
	writeSys("board/id", boardID+"\n")
	writeSys("probe/id", "probe-01\n")
	writeSys("gpio/reset", "1\n")
	writeSys("gpio/relay", "open\n")

	// sysfsReader edge cases: nil/cancelled ctx, invalid path, empty root, symlink escape, dir, oversized, valid.
	sr := sysfsReader{Root: sysRoot}
	if _, err := sr.ReadSignal(nil, "board/id"); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("sysfsReader nil ctx = %v", err)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sr.ReadSignal(cancelCtx, "board/id"); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("sysfsReader cancelled ctx = %v", err)
	}
	if _, err := sr.ReadSignal(context.Background(), "../escape"); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("sysfsReader traversal = %v", err)
	}
	if _, err := (sysfsReader{}).ReadSignal(context.Background(), "board/id"); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("sysfsReader empty root = %v", err)
	}
	if _, err := sr.ReadSignal(context.Background(), "board"); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("sysfsReader dir = %v", err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(outside, []byte("nope"), 0o600)
	_ = os.Symlink(outside, filepath.Join(sysRoot, "board", "escape"))
	if _, err := sr.ReadSignal(context.Background(), "board/escape"); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("sysfsReader symlink escape = %v", err)
	}
	writeSys("board/huge", strings.Repeat("x", 5000))
	if _, err := sr.ReadSignal(context.Background(), "board/huge"); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("sysfsReader oversized = %v", err)
	}
	got, err := sr.ReadSignal(context.Background(), "board/id")
	if err != nil || strings.TrimSpace(got) != boardID {
		t.Fatalf("sysfsReader valid = (%q, %v)", got, err)
	}

	// NewLinuxObserverFromFile & newLinuxObserver validation errors.
	if _, err := NewLinuxObserverFromFile(filepath.Join(t.TempDir(), "absent.json"), LinuxObserverConfig{}); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("NewLinuxObserverFromFile missing = %v", err)
	}
	if _, err := newLinuxObserver(LinuxObserverConfig{Profile: prof, ProfileSHA256: profSHA}); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("newLinuxObserver nil gate = %v", err)
	}
	gate := NewSerialGate()
	if _, err := newLinuxObserver(LinuxObserverConfig{
		Profile: prof, ProfileSHA256: profSHA, Gate: gate,
		Readers: map[string]SignalReader{"": signalReadFunc(func(context.Context, string) (string, error) { return "", nil })},
	}); !errors.Is(err, errUnknownSignal) {
		t.Fatalf("newLinuxObserver empty reader key = %v", err)
	}
	if _, err := newLinuxObserver(LinuxObserverConfig{
		Profile: prof, ProfileSHA256: profSHA, Gate: gate,
	}); !errors.Is(err, errUnknownSignal) {
		t.Fatalf("newLinuxObserver missing tapo/sensor reader = %v", err)
	}

	tapoVal := "off"
	var tapoErr error
	sensorVal := "12.5"
	var sensorErr error
	var mu sync.Mutex
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }

	obs, err := NewLinuxObserverFromFile(profPath, LinuxObserverConfig{
		SysRoot:   sysRoot,
		Gate:      gate,
		Inspector: w23StubInspector{},
		Now:       nowFn,
		Readers: map[string]SignalReader{
			"tapo": signalReadFunc(func(_ context.Context, _ string) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				return tapoVal, tapoErr
			}),
			"sensor": signalReadFunc(func(_ context.Context, _ string) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				return sensorVal, sensorErr
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewLinuxObserverFromFile valid: %v", err)
	}

	chal := w23ValidChallenge(boardID, profSHA, now)
	ctx := context.Background()

	// Nil receiver / nil ctx / profile mismatch / cancelled ctx.
	if _, err := (*LinuxObserver)(nil).ObserveNeutral(ctx, chal); !errors.Is(err, errGateUnavailable) {
		t.Fatalf("nil observer = %v", err)
	}
	if _, err := obs.ObserveNeutral(nil, chal); !errors.Is(err, errGateUnavailable) {
		t.Fatalf("nil ctx = %v", err)
	}
	badChal := chal
	badChal.BoardID = "other-board"
	if _, err := obs.ObserveNeutral(ctx, badChal); !errors.Is(err, errProfileMismatch) {
		t.Fatalf("mismatched challenge = %v", err)
	}
	if _, err := obs.ObserveNeutral(cancelCtx, chal); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx ObserveNeutral = %v", err)
	}

	// Happy path + full sign & verify round-trip.
	observation, err := obs.ObserveNeutral(ctx, chal)
	if err != nil || !observation.Neutral || len(observation.Evidence) == 0 {
		t.Fatalf("ObserveNeutral valid = (%+v, %v)", observation, err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	producer, err := NewProducer("key-w23", priv, obs, nowFn)
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	receipt, err := producer.ProduceNeutralReceipt(ctx, chal)
	if err != nil {
		t.Fatalf("ProduceNeutralReceipt: %v", err)
	}
	verifier, err := newVerifier(map[string]ed25519.PublicKey{"key-w23": pub}, nowFn)
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	if err := verifier.VerifyNeutralReceipt(ctx, chal, receipt); err != nil {
		t.Fatalf("VerifyNeutralReceipt: %v", err)
	}

	// Signal mismatch & error branches on ObserveNeutral.
	mu.Lock()
	tapoVal = "on"
	mu.Unlock()
	if _, err := obs.ObserveNeutral(ctx, chal); !errors.Is(err, errSignalMismatch) {
		t.Fatalf("state mismatch = %v", err)
	}
	mu.Lock()
	tapoVal = "off"
	tapoErr = errors.New("tapo offline")
	mu.Unlock()
	if _, err := obs.ObserveNeutral(ctx, chal); !errors.Is(err, errSignalMismatch) {
		t.Fatalf("state read error = %v", err)
	}
	mu.Lock()
	tapoErr = nil
	sensorVal = "9999"
	mu.Unlock()
	if _, err := obs.ObserveNeutral(ctx, chal); !errors.Is(err, errSignalMismatch) {
		t.Fatalf("sensor out of range = %v", err)
	}
	mu.Lock()
	sensorVal = "NaN"
	mu.Unlock()
	if _, err := obs.ObserveNeutral(ctx, chal); !errors.Is(err, errSignalMismatch) {
		t.Fatalf("sensor NaN = %v", err)
	}
	mu.Lock()
	sensorErr = errors.New("adc error")
	mu.Unlock()
	if _, err := obs.ObserveNeutral(ctx, chal); !errors.Is(err, errSignalMismatch) {
		t.Fatalf("sensor read error = %v", err)
	}
	mu.Lock()
	sensorErr = nil
	sensorVal = "12.5"
	mu.Unlock()

	// Identity mismatch.
	writeSys("probe/id", "wrong-probe\n")
	if _, err := obs.ObserveNeutral(ctx, chal); !errors.Is(err, errSignalMismatch) {
		t.Fatalf("identity mismatch = %v", err)
	}
	writeSys("probe/id", "probe-01\n")

	// Hardware busy via inspector.
	busyObs := *obs
	busyObs.idle = w23StubInspector{err: errors.New("tool active")}
	if _, err := busyObs.ObserveNeutral(ctx, chal); !errors.Is(err, errHardwareBusy) {
		t.Fatalf("inspector busy = %v", err)
	}

	// 8-goroutine -race stress across SerialGate + ObserveNeutral + ProduceNeutralReceipt + VerifyNeutralReceipt.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rcpt, err := producer.ProduceNeutralReceipt(ctx, chal)
			if err != nil {
				t.Errorf("worker %d produce: %v", id, err)
				return
			}
			if err := verifier.VerifyNeutralReceipt(ctx, chal, rcpt); err != nil {
				t.Errorf("worker %d verify: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestNeutralLinuxActivityInspectorCheckIdleW23(t *testing.T) {
	ctx := context.Background()
	procRoot := t.TempDir()
	devRoot := "/dev"

	// Validation errors.
	if err := (linuxActivityInspector{}).CheckIdle(ctx, nil, nil); !errors.Is(err, errObservationAbsent) {
		t.Fatalf("empty inspector = %v", err)
	}
	if err := (linuxActivityInspector{ProcRoot: procRoot, DevRoot: devRoot}).CheckIdle(nil, nil, nil); !errors.Is(err, errObservationAbsent) {
		t.Fatalf("nil ctx inspector = %v", err)
	}
	insp := linuxActivityInspector{ProcRoot: procRoot, DevRoot: devRoot}
	if err := insp.CheckIdle(ctx, []string{"JLinkExe"}, []string{"/tmp/not-under-dev"}); !errors.Is(err, errInvalidProfile) {
		t.Fatalf("device outside devRoot = %v", err)
	}
	fakeDevRoot := t.TempDir()
	regFile := filepath.Join(fakeDevRoot, "notadev")
	_ = os.WriteFile(regFile, []byte("x"), 0o600)
	if err := (linuxActivityInspector{ProcRoot: procRoot, DevRoot: fakeDevRoot}).CheckIdle(ctx, nil, []string{regFile}); !errors.Is(err, errObservationAbsent) {
		t.Fatalf("non-device in devRoot = %v", err)
	}

	// Clean fake procRoot with non-numeric dir + harmless process + regular fd symlink.
	_ = os.Mkdir(filepath.Join(procRoot, "self"), 0o755)
	p100 := filepath.Join(procRoot, "100")
	_ = os.MkdirAll(filepath.Join(p100, "fd"), 0o755)
	_ = os.WriteFile(filepath.Join(p100, "comm"), []byte("sleep\n"), 0o600)
	_ = os.WriteFile(filepath.Join(p100, "cmdline"), []byte("/bin/sleep\x0010\x00"), 0o600)
	harmless := filepath.Join(t.TempDir(), "log.txt")
	_ = os.WriteFile(harmless, []byte("ok"), 0o600)
	_ = os.Symlink(harmless, filepath.Join(p100, "fd", "3"))

	if err := insp.CheckIdle(ctx, []string{"JLinkExe", "custom-flasher-tool-longname"}, []string{"/dev/null"}); err != nil {
		t.Fatalf("clean CheckIdle = %v", err)
	}

	// Process holding open descriptor to protected device (/dev/null) -> errHardwareBusy.
	_ = os.Symlink("/dev/null", filepath.Join(p100, "fd", "4"))
	if err := insp.CheckIdle(ctx, []string{"JLinkExe"}, []string{"/dev/null"}); !errors.Is(err, errHardwareBusy) {
		t.Fatalf("held device fd = %v, want errHardwareBusy", err)
	}
	_ = os.Remove(filepath.Join(p100, "fd", "4"))

	// Unresolved dangling symlink into /dev -> errObservationAbsent when devices non-empty.
	_ = os.Symlink("/dev/nonexistent-fixture-w23", filepath.Join(p100, "fd", "5"))
	if err := insp.CheckIdle(ctx, []string{"JLinkExe"}, []string{"/dev/null"}); !errors.Is(err, errObservationAbsent) {
		t.Fatalf("unresolved /dev fd = %v, want errObservationAbsent", err)
	}
	_ = os.Remove(filepath.Join(p100, "fd", "5"))

	// Protected process in cmdline -> errHardwareBusy.
	_ = os.WriteFile(filepath.Join(p100, "cmdline"), []byte("/usr/bin/python3\x00/opt/tools/tapo_control.py\x00"), 0o600)
	if err := insp.CheckIdle(ctx, []string{"tapo_control.py"}, []string{"/dev/null"}); !errors.Is(err, errHardwareBusy) {
		t.Fatalf("cmdline protected = %v, want errHardwareBusy", err)
	}

	// Oversized cmdline (>128 KiB) -> errObservationAbsent.
	_ = os.WriteFile(filepath.Join(p100, "cmdline"), make([]byte, (128<<10)+5), 0o600)
	if err := insp.CheckIdle(ctx, []string{"JLinkExe"}, []string{"/dev/null"}); !errors.Is(err, errObservationAbsent) {
		t.Fatalf("oversized cmdline = %v, want errObservationAbsent", err)
	}
	_ = os.WriteFile(filepath.Join(p100, "cmdline"), []byte("/bin/sleep\x00"), 0o600)

	// Protected process in comm (truncated 15-char kernel comm) -> errHardwareBusy.
	_ = os.WriteFile(filepath.Join(p100, "comm"), []byte("custom-flasher-\n"), 0o600)
	if err := insp.CheckIdle(ctx, []string{"custom-flasher-tool-longname"}, []string{"/dev/null"}); !errors.Is(err, errHardwareBusy) {
		t.Fatalf("truncated comm protected = %v, want errHardwareBusy", err)
	}

	// Protected ra8_probe in comm under defaultProtectedProcesses -> errHardwareBusy.
	hasRa8Probe := false
	for _, proc := range defaultProtectedProcesses {
		if proc == "ra8_probe" {
			hasRa8Probe = true
			break
		}
	}
	if !hasRa8Probe {
		t.Fatalf("defaultProtectedProcesses must include ra8_probe, got %v", defaultProtectedProcesses)
	}
	_ = os.WriteFile(filepath.Join(p100, "comm"), []byte("ra8_probe\n"), 0o600)
	if err := insp.CheckIdle(ctx, defaultProtectedProcesses, []string{"/dev/null"}); !errors.Is(err, errHardwareBusy) {
		t.Fatalf("ra8_probe comm protected = %v, want errHardwareBusy", err)
	}

	// numericPID edge cases.
	if numericPID("") || numericPID("12a") || !numericPID("12345") {
		t.Fatal("numericPID mismatch")
	}
}

func FuzzNeutralLinuxObserverW23(f *testing.F) {
	f.Add("1234", "board/id", "ra8_probe")
	f.Add("1234", "board/id", "JLinkExe")
	f.Add("self", "../escape", "custom-flasher-tool-longname")
	f.Add("", "a/b/c", "")

	sysRoot := f.TempDir()
	_ = os.MkdirAll(filepath.Join(sysRoot, "board"), 0o755)
	_ = os.WriteFile(filepath.Join(sysRoot, "board", "id"), []byte("ek-ra8d2-01\n"), 0o600)
	sr := sysfsReader{Root: sysRoot}

	f.Fuzz(func(t *testing.T, pidStr, relTarget, procName string) {
		if len(pidStr) > 64 || len(relTarget) > 256 || len(procName) > 64 {
			return
		}
		if strings.ContainsRune(relTarget, 0) {
			return
		}
		_ = numericPID(pidStr)
		_ = truncatedProtectedNames([]string{procName})
		_, _ = sr.ReadSignal(context.Background(), relTarget)
	})
}
