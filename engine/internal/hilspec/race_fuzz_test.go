// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilspec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/hilpolicy"
)

type stubObsSource struct {
	mu   sync.Mutex
	rows []HistoricalObservation
	err  error
}

func (s *stubObsSource) Observations(ctx context.Context, _ Workload) ([]HistoricalObservation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	out := make([]HistoricalObservation, len(s.rows))
	copy(out, s.rows)
	return out, nil
}

func TestParseAndLoadValidation(t *testing.T) {
	validCases := []struct {
		name string
		body string
		mode Mode
	}{
		{
			name: "uart_scrape full",
			mode: ModeUARTScrape,
			body: strings.Join([]string{
				"# comment line",
				"",
				`HIL_MODE=uart_scrape`,
				`HIL_EXPECT="verdict=PASS_COMPLETE"`,
				`HIL_EXPECT_NEGATIVE="^HardFault|lpm.*failed"`,
				`HIL_TIMEOUT_S=25`,
				`HIL_MAX_TIMEOUT_S=60`,
				`HIL_FAULT_EXPECTED=0`,
			}, "\n"),
		},
		{
			name: "rtt_scrape short ok",
			mode: ModeRTTScrape,
			body: "HIL_MODE=rtt_scrape\nHIL_EXPECT=\"OK_123\"\nHIL_EXPECT_SHORT_OK=1\nHIL_RTT_BUF_SYMBOL=_SEGGER_RTT\n",
		},
		{
			name: "hil_eth_tcp phases fit",
			mode: ModeEthernetTCP,
			body: "HIL_MODE=hil_eth_tcp\nHIL_BOARD_IP=192.0.2.10\nHIL_PORT=5001\nHIL_PROTO=tcp\nHIL_BOOT_TIMEOUT_S=10\nHIL_PROBE_TIMEOUT_S=15\nHIL_MAX_TIMEOUT_S=25\n",
		},
		{
			name: "jlink_memprobe phases fit",
			mode: ModeJLinkMemprobe,
			body: "HIL_MODE=jlink_memprobe\nHIL_PROBE_SYMBOL=g_tick_count\nHIL_PROBE_FAILURE_SYMBOL=g_err_count\nHIL_PROBE_BOOT_S=5\nHIL_PROBE_SECONDS=10\nHIL_MAX_TIMEOUT_S=20\n",
		},
		{
			name: "alive ignores unused eth knobs",
			mode: ModeAlive,
			body: "HIL_MODE=alive\nHIL_BOOT_S=5\nHIL_BOOT_TIMEOUT_S=99\nHIL_MAX_TIMEOUT_S=10\n",
		},
		{
			name: "c6_camera_livestream",
			mode: ModeC6CameraLivestream,
			body: "HIL_MODE=c6_camera_livestream\nHIL_FRAME_WIDTH=320\nHIL_FRAME_HEIGHT=240\nHIL_PROVISION_WIFI=1\n",
		},
	}
	for _, tc := range validCases {
		spec, err := parse(strings.NewReader(tc.body), "examples/demo/hil.conf")
		if err != nil {
			t.Fatalf("%s: unexpected parse error: %v", tc.name, err)
		}
		if spec.Mode != tc.mode {
			t.Fatalf("%s: mode=%q want %q", tc.name, spec.Mode, tc.mode)
		}
	}

	if _, err := parse(nil, "examples/demo/hil.conf"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("nil reader must fail")
	}
	if _, err := parse(strings.NewReader(strings.Repeat("#", maxManifestBytes+1)), "examples/demo/hil.conf"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("oversized manifest must fail")
	}

	badCases := []struct {
		name string
		body string
	}{
		{"missing mode", `HIL_TIMEOUT_S=10`},
		{"unknown key", "HIL_MODE=alive\nFOO=bar\n"},
		{"duplicate key", "HIL_MODE=alive\nHIL_MODE=alive\n"},
		{"bad flag", "HIL_MODE=alive\nHIL_SELF_BUILD=yes\n"},
		{"bad duration zero", "HIL_MODE=alive\nHIL_TIMEOUT_S=0\n"},
		{"bad port", "HIL_MODE=hil_eth_tcp\nHIL_PORT=70000\n"},
		{"shell dollar", "HIL_MODE=alive\nHIL_EMU_ARGS=\"$(id)\"\n"},
		{"shell backtick", "HIL_MODE=alive\nHIL_EMU_ARGS=\"`id`\"\n"},
		{"unterminated quote", "HIL_MODE=alive\nHIL_EMU_ARGS=\"abc\n"},
		{"unescaped inner quote", "HIL_MODE=alive\nHIL_EMU_ARGS=\"a\"b\"\n"},
		{"unquoted metachar", "HIL_MODE=alive\nHIL_EMU_ARGS=a;b\n"},
		{"unsupported mode", "HIL_MODE=bogus\n"},
		{"bad board ip", "HIL_MODE=hil_eth_tcp\nHIL_BOARD_IP=not-an-ip\n"},
		{"bad proto", "HIL_MODE=hil_eth_tcp\nHIL_PROTO=icmp\n"},
		{"bad symbol", "HIL_MODE=jlink_memprobe\nHIL_PROBE_SYMBOL=9bad\n"},
		{"bad negative regex", "HIL_MODE=alive\nHIL_EXPECT_NEGATIVE=\"[unclosed\"\n"},
		{"uart missing expect", "HIL_MODE=uart_scrape\n"},
		{"uart weak expect", "HIL_MODE=uart_scrape\nHIL_EXPECT=\"short\"\n"},
		{"forbidden literal in expect", "HIL_MODE=uart_scrape\nHIL_EXPECT=\"verdict=FAIL_CASE\"\nHIL_EXPECT_NEGATIVE=\"FAIL|ok=N\"\n"},
		{"forbidden foldcase uart", "HIL_MODE=uart_scrape\nHIL_EXPECT=\"verdict=PASS_OK\"\nHIL_EXPECT_NEGATIVE=\"pass\"\n"},
		{"forbidden foldcase rtt", "HIL_MODE=rtt_scrape\nHIL_EXPECT=\"verdict=PASS_OK\"\nHIL_EXPECT_NEGATIVE=\"(?i)pass\"\n"},
		{"forbidden capture group", "HIL_MODE=rtt_scrape\nHIL_EXPECT=\"verdict=ERROR_OK\"\nHIL_EXPECT_NEGATIVE=\"(ERROR)\"\n"},
		{"forbidden empty branch", "HIL_MODE=rtt_scrape\nHIL_EXPECT=\"verdict=PASS_OK\"\nHIL_EXPECT_NEGATIVE=\"FAIL|\"\n"},
		{"safety cap below timeout", "HIL_MODE=alive\nHIL_TIMEOUT_S=30\nHIL_MAX_TIMEOUT_S=20\n"},
		{"eth phases exceed cap", "HIL_MODE=hil_eth_tcp\nHIL_BOOT_TIMEOUT_S=20\nHIL_PROBE_TIMEOUT_S=15\nHIL_MAX_TIMEOUT_S=30\n"},
		{"memprobe phases exceed cap", "HIL_MODE=jlink_memprobe\nHIL_PROBE_BOOT_S=15\nHIL_PROBE_SECONDS=20\nHIL_MAX_TIMEOUT_S=30\n"},
		{"alive boot exceeds cap", "HIL_MODE=alive\nHIL_BOOT_S=25\nHIL_MAX_TIMEOUT_S=20\n"},
	}
	for _, tc := range badCases {
		if _, err := parse(strings.NewReader(tc.body), "examples/demo/hil.conf"); !errors.Is(err, ErrInvalidManifest) {
			t.Errorf("%s: expected ErrInvalidManifest, got %v", tc.name, err)
		}
	}

	// Filesystem Load security checks.
	root := t.TempDir()
	demoDir := filepath.Join(root, "examples", "demo")
	if err := os.MkdirAll(demoDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	confPath := filepath.Join(demoDir, "hil.conf")
	if err := os.WriteFile(confPath, []byte("HIL_MODE=alive\nHIL_TIMEOUT_S=15\n"), 0o644); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	loaded, err := Load(root, "examples/demo/hil.conf")
	if err != nil || loaded.Mode != ModeAlive || loaded.TimeoutSeconds != 15 {
		t.Fatalf("Load valid failed: spec=%+v err=%v", loaded, err)
	}

	for _, badPath := range []string{
		confPath,
		"examples/demo/other.conf",
		"../examples/demo/hil.conf",
		"outside/hil.conf",
		`examples\demo\hil.conf`,
	} {
		if _, err := Load(root, badPath); !errors.Is(err, errUnsafePath) {
			t.Errorf("Load(%q) expected errUnsafePath, got %v", badPath, err)
		}
	}

	// Directory named hil.conf must be rejected as non-regular.
	dirConf := filepath.Join(root, "examples", "dircase", "hil.conf")
	if err := os.MkdirAll(dirConf, 0o755); err != nil {
		t.Fatalf("mkdir dirConf: %v", err)
	}
	if _, err := Load(root, "examples/dircase/hil.conf"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("directory hil.conf expected ErrInvalidManifest, got %v", err)
	}

	// Symlink escape outside examples/.
	outsideFile := filepath.Join(root, "secret.conf")
	if err := os.WriteFile(outsideFile, []byte("HIL_MODE=alive\n"), 0o644); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	symDir := filepath.Join(root, "examples", "symcase")
	if err := os.MkdirAll(symDir, 0o755); err != nil {
		t.Fatalf("mkdir symDir: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(symDir, "hil.conf")); err == nil {
		if _, err := Load(root, "examples/symcase/hil.conf"); !errors.Is(err, errUnsafePath) {
			t.Fatalf("symlink escape expected errUnsafePath, got %v", err)
		}
	}
}

func TestVerifyTextCapture(t *testing.T) {
	uartSpec := Spec{
		Path:           "examples/uart/hil.conf",
		Mode:           ModeUARTScrape,
		Expect:         "verdict=PASS_OK",
		ExpectNegative: "^HardFault|verdict=FAIL$",
	}
	if err := VerifyTextCapture(uartSpec, []byte("boot ok\nverdict=PASS_OK\n")); err != nil {
		t.Fatalf("valid uart capture failed: %v", err)
	}
	// UART negative is case-insensitive and line-anchored.
	if err := VerifyTextCapture(uartSpec, []byte("verdict=PASS_OK\nhardfault in task\n")); !errors.Is(err, errNegativeExpectation) {
		t.Fatalf("expected case-insensitive ^HardFault match, got %v", err)
	}
	// Trailing newline must NOT create an empty line for ^$.
	emptyLineSpec := Spec{
		Mode:           ModeRTTScrape,
		Expect:         "verdict=PASS_OK",
		ExpectNegative: "^$",
	}
	if err := VerifyTextCapture(emptyLineSpec, []byte("verdict=PASS_OK\n")); err != nil {
		t.Fatalf("trailing newline must not trigger ^$: %v", err)
	}
	// RTT negative is case-sensitive.
	rttSpec := Spec{
		Mode:           ModeRTTScrape,
		Expect:         "verdict=PASS_OK",
		ExpectNegative: "ERROR",
	}
	if err := VerifyTextCapture(rttSpec, []byte("verdict=PASS_OK\nerror ignored\n")); err != nil {
		t.Fatalf("RTT negative must be case-sensitive: %v", err)
	}
	if err := VerifyTextCapture(rttSpec, []byte("verdict=PASS_OK\nERROR fatal\n")); !errors.Is(err, errNegativeExpectation) {
		t.Fatalf("RTT negative expected match, got %v", err)
	}
	// Dot must not cross newline.
	dotSpec := Spec{Mode: ModeRTTScrape, Expect: "verdict=PASS_OK", ExpectNegative: "foo.bar"}
	if err := VerifyTextCapture(dotSpec, []byte("verdict=PASS_OK\nfoo\nbar\n")); err != nil {
		t.Fatalf("dot must not span newline: %v", err)
	}

	if err := VerifyTextCapture(Spec{Mode: ModeAlive}, []byte("ok")); !errors.Is(err, errUnsupportedCaptureMode) {
		t.Fatalf("expected errUnsupportedCaptureMode, got %v", err)
	}
	if err := VerifyTextCapture(Spec{Mode: ModeUARTScrape}, []byte("ok")); !errors.Is(err, errMissingExpectation) {
		t.Fatalf("expected errMissingExpectation, got %v", err)
	}
	if err := VerifyTextCapture(Spec{Mode: ModeUARTScrape, Expect: "short"}, []byte("short")); !errors.Is(err, errWeakExpectation) {
		t.Fatalf("expected errWeakExpectation, got %v", err)
	}
	if err := VerifyTextCapture(Spec{
		Mode:   ModeUARTScrape,
		Expect: "short",
		Values: map[string]Value{"HIL_EXPECT_SHORT_OK": {Kind: flagValue, Flag: true}},
	}, []byte("short")); err != nil {
		t.Fatalf("short ok flag must allow short expect: %v", err)
	}
	if err := VerifyTextCapture(uartSpec, []byte("missing")); !errors.Is(err, errExpectationNotFound) {
		t.Fatalf("expected errExpectationNotFound, got %v", err)
	}
	if err := VerifyTextCapture(Spec{Mode: ModeRTTScrape, Expect: "verdict=PASS_OK", ExpectNegative: "[bad"}, []byte("verdict=PASS_OK")); err == nil {
		t.Fatalf("malformed negative regex must fail")
	}
}

func TestDecideAndConcurrency(t *testing.T) {
	spec := Spec{
		Path:                 "examples/demo/hil.conf",
		Mode:                 ModeUARTScrape,
		Expect:               "verdict=PASS_OK",
		TimeoutSeconds:       20,
		TimeoutDeclared:      true,
		SafetyMaximumSeconds: 50,
	}
	wl := Workload{
		ManifestPath:    spec.Path,
		BoardModel:      "ek-ra8d2",
		FixtureRevision: "rev1",
		ProfileSHA256:   "0123456789abcdef",
		ProgramFamily:   "uart",
		Mode:            spec.Mode,
	}
	opts := Options{FlashRestoreBound: 15 * time.Second, SafetyMaximum: 45 * time.Second}

	// Nil source fallback.
	dec, err := Decide(context.Background(), spec, wl, nil, opts)
	if err != nil {
		t.Fatalf("Decide nil source: %v", err)
	}
	if dec.ValidityWindow != 20*time.Second || dec.SafetyMaximum != 45*time.Second || dec.MinimumLeaseBudget() != 35*time.Second {
		t.Fatalf("unexpected fallback decision: %+v", dec)
	}

	// Invalid options / cap below fallback.
	if _, err := Decide(context.Background(), spec, wl, nil, Options{FlashRestoreBound: 0}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("zero FlashRestoreBound must fail")
	}
	if _, err := Decide(context.Background(), spec, wl, nil, Options{FlashRestoreBound: time.Second, SafetyMaximum: 10 * time.Second}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("cap below fallback must fail")
	}

	// Source with mixed valid + rejected rows and capping.
	otherWL := wl
	otherWL.BoardModel = "other"
	rows := []HistoricalObservation{
		{Workload: otherWL, Duration: 10 * time.Second, Succeeded: true, EvidenceComplete: true},
		{Workload: wl, Duration: 10 * time.Second, Succeeded: false, EvidenceComplete: true},
		{Workload: wl, Duration: 10 * time.Second, Succeeded: true, EvidenceComplete: false},
		{Workload: wl, Duration: 10 * time.Second, Succeeded: true, EvidenceComplete: true, TimedOut: true},
		{Workload: wl, Duration: 30 * time.Second, Succeeded: true, EvidenceComplete: true},
		{Workload: wl, Duration: 32 * time.Second, Succeeded: true, EvidenceComplete: true},
		{Workload: wl, Duration: 35 * time.Second, Succeeded: true, EvidenceComplete: true},
		{Workload: wl, Duration: 38 * time.Second, Succeeded: true, EvidenceComplete: true},
		{Workload: wl, Duration: 40 * time.Second, Succeeded: true, EvidenceComplete: true},
	}
	src := &stubObsSource{rows: rows}
	dec, err = Decide(context.Background(), spec, wl, src, opts)
	if err != nil {
		t.Fatalf("Decide with history: %v", err)
	}
	if dec.RejectedRows != 4 || dec.Samples != 5 || dec.ValidityWindow > 45*time.Second {
		t.Fatalf("unexpected history decision: %+v", dec)
	}

	// Bad duration in successful row -> ErrInvalidHistory.
	badDurSrc := &stubObsSource{rows: []HistoricalObservation{{Workload: wl, Duration: 0, Succeeded: true, EvidenceComplete: true}}}
	if _, err := Decide(context.Background(), spec, wl, badDurSrc, opts); !errors.Is(err, ErrInvalidHistory) {
		t.Fatalf("zero duration expected ErrInvalidHistory, got %v", err)
	}
	overDurSrc := &stubObsSource{rows: []HistoricalObservation{{Workload: wl, Duration: time.Duration(hilpolicy.MaximumSeconds+1) * time.Second, Succeeded: true, EvidenceComplete: true}}}
	if _, err := Decide(context.Background(), spec, wl, overDurSrc, opts); !errors.Is(err, ErrInvalidHistory) {
		t.Fatalf("over-max duration expected ErrInvalidHistory, got %v", err)
	}

	// Too many rows -> ErrInvalidHistory.
	tooManySrc := &stubObsSource{rows: make([]HistoricalObservation, maxHistoryRows+1)}
	if _, err := Decide(context.Background(), spec, wl, tooManySrc, opts); !errors.Is(err, ErrInvalidHistory) {
		t.Fatalf("too many rows expected ErrInvalidHistory, got %v", err)
	}

	// Cancelled context propagates cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Decide(ctx, spec, wl, src, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx expected context.Canceled, got %v", err)
	}

	// Concurrent Decide + VerifyTextCapture + parse under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Decide(context.Background(), spec, wl, src, opts); err != nil {
				t.Errorf("concurrent Decide: %v", err)
			}
			if err := VerifyTextCapture(spec, []byte("verdict=PASS_OK\n")); err != nil {
				t.Errorf("concurrent VerifyTextCapture: %v", err)
			}
			if _, err := parse(strings.NewReader("HIL_MODE=uart_scrape\nHIL_EXPECT=\"verdict=PASS_OK\"\n"), "examples/a/hil.conf"); err != nil {
				t.Errorf("concurrent parse: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzParseManifest(f *testing.F) {
	f.Add("HIL_MODE=uart_scrape\nHIL_EXPECT=\"verdict=PASS_OK\"\nHIL_EXPECT_NEGATIVE=\"^HardFault\"\n")
	f.Add("HIL_MODE=hil_eth_tcp\nHIL_BOARD_IP=192.0.2.1\nHIL_PORT=8080\nHIL_PROTO=tcp\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, body string) {
		spec, err := parse(strings.NewReader(body), "examples/fuzz/hil.conf")
		if err == nil && (spec.Mode == ModeUARTScrape || spec.Mode == ModeRTTScrape) {
			verr := VerifyTextCapture(spec, []byte(spec.Expect))
			if errors.Is(verr, errMissingExpectation) || errors.Is(verr, errWeakExpectation) {
				t.Fatalf("parsed text-capture spec failed basic expectation contract: %v", verr)
			}
		}
	})
}

func FuzzVerifyTextCapture(f *testing.F) {
	f.Add(true, "verdict=PASS_OK", "^HardFault|FAIL$", []byte("verdict=PASS_OK\n"))
	f.Add(false, "verdict=PASS_OK", "ERROR", []byte("verdict=PASS_OK\nerror\n"))
	f.Fuzz(func(_ *testing.T, uart bool, expect, neg string, captured []byte) {
		mode := ModeRTTScrape
		if uart {
			mode = ModeUARTScrape
		}
		_ = VerifyTextCapture(Spec{Mode: mode, Expect: expect, ExpectNegative: neg}, captured)
	})
}
