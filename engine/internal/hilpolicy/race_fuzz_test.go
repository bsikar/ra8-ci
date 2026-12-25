// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilpolicy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func setupHILApp(t *testing.T, app, content string) string {
	t.Helper()
	root := t.TempDir()
	appDir := filepath.Join(root, "examples", "ek_ra8d2", "hw_validated", "hil", app)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir hil app: %v", err)
	}
	if content != "" {
		if err := os.WriteFile(filepath.Join(appDir, "hil.conf"), []byte(content), 0o644); err != nil {
			t.Fatalf("write hil.conf: %v", err)
		}
	}
	return root
}

func TestHILPolicyDeclaredTimeoutEdgeCasesAndConcurrency(t *testing.T) {
	// Absent config returns found=false, err=nil.
	absentRoot := setupHILApp(t, "blink_app", "")
	if sec, found, err := declaredTimeout(absentRoot, "blink_app"); err != nil || found || sec != 0 {
		t.Fatalf("absent config = (%d,%v,%v), want (0,false,nil)", sec, found, err)
	}

	// Valid config with unrelated vars and comments, read concurrently under -race.
	validRoot := setupHILApp(t, "sensor_app", "# comment\nRA8_HIL_TIMEOUT_S=999\nHIL_TIMEOUT_S=120\nOTHER=1\n")
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sec, found, err := declaredTimeout(validRoot, "sensor_app")
			if err != nil || !found || sec != 120 {
				t.Errorf("concurrent declaredTimeout = (%d,%v,%v), want (120,true,nil)", sec, found, err)
			}
		}()
	}
	wg.Wait()

	// Invalid app name.
	if _, _, err := declaredTimeout(validRoot, "../escape"); err == nil {
		t.Fatal("invalid app name must fail")
	}

	// Unreadable shell syntax, blocks, duplicates, and bounds.
	badConfigs := map[string]string{
		"export-syntax":   "export HIL_TIMEOUT_S=120\n",
		"append-syntax":   "HIL_TIMEOUT_S+=60\n",
		"unset-line":      "HIL_TIMEOUT_S=120\nunset HIL_TIMEOUT_S\n",
		"bare-ident":      "HIL_TIMEOUT_S\n",
		"inside-if":       "if true; then\nHIL_TIMEOUT_S=90\nfi\n",
		"unclosed-block":  "HIL_TIMEOUT_S=90\nif true; then\nOTHER=1\n",
		"duplicate-decl":  "HIL_TIMEOUT_S=60\nHIL_TIMEOUT_S=90\n",
		"shell-expansion": "HIL_TIMEOUT_S=$MY_TIMEOUT\n",
		"spaced-assign":   "HIL_TIMEOUT_S = 60\n",
		"zero-value":      "HIL_TIMEOUT_S=0\n",
		"above-max":       "HIL_TIMEOUT_S=3601\n",
	}
	for name, cfg := range badConfigs {
		t.Run(name, func(t *testing.T) {
			root := setupHILApp(t, "app1", cfg)
			if _, _, err := declaredTimeout(root, "app1"); err == nil {
				t.Fatalf("%s: expected error for config %q", name, cfg)
			}
		})
	}

	// Symlink escape and dangling symlink must be refused.
	if runtime.GOOS != "windows" {
		root := setupHILApp(t, "esc_app", "")
		outside := filepath.Join(t.TempDir(), "outside.conf")
		if err := os.WriteFile(outside, []byte("HIL_TIMEOUT_S=60\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		confPath := filepath.Join(root, "examples", "ek_ra8d2", "hw_validated", "hil", "esc_app", "hil.conf")
		if err := os.Symlink(outside, confPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := declaredTimeout(root, "esc_app"); err == nil {
			t.Fatal("escaped symlink hil.conf must fail")
		}
		_ = os.Remove(confPath)
		if err := os.Symlink(filepath.Join(root, "does-not-exist"), confPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := declaredTimeout(root, "esc_app"); !errors.Is(err, errUnresolvableConfig) {
			t.Fatalf("dangling symlink err = %v, want errUnresolvableConfig", err)
		}
	}
}

func TestHILPolicyChooseBoundariesAndCensoring(t *testing.T) {
	if _, err := Choose(0, true, nil); err == nil {
		t.Fatal("Choose declared=0 must fail")
	}
	if _, err := Choose(MaximumSeconds+1, true, nil); err == nil {
		t.Fatal("Choose declared>MaximumSeconds must fail")
	}
	if _, err := Choose(0, false, []Observation{{Duration: 0}}); err == nil {
		t.Fatal("Choose zero-duration observation must fail")
	}

	// Default fallback when < 5 samples and no declared value.
	d, err := Choose(0, false, []Observation{{Duration: 5 * time.Second}})
	if err != nil || d.Source != "default" || d.Seconds != DefaultSeconds {
		t.Fatalf("default fallback = %+v, err=%v", d, err)
	}

	// Declared fallback raised when observed evidence is lower than declared floor.
	fast := []Observation{
		{Duration: 2 * time.Second},
		{Duration: 3 * time.Second},
		{Duration: 2 * time.Second},
		{Duration: 3 * time.Second},
		{Duration: 2 * time.Second},
	}
	d, err = Choose(60, true, fast)
	if err != nil || d.Source != "observed" || !d.RaisedToFallback || d.Seconds != 60 {
		t.Fatalf("raised to fallback = %+v, err=%v", d, err)
	}

	// Right-censored timeout demands >= 1.5x observed max.
	censored := []Observation{
		{Duration: 20 * time.Second},
		{Duration: 22 * time.Second},
		{Duration: 21 * time.Second},
		{Duration: 23 * time.Second},
		{Duration: 100 * time.Second, TimedOut: true},
	}
	d, err = Choose(30, true, censored)
	if err != nil || d.Censored != 1 || d.Seconds < 150 {
		t.Fatalf("censored decision = %+v, err=%v", d, err)
	}

	// Huge observations clip to MaximumSeconds.
	huge := make([]Observation, 5)
	for i := range huge {
		huge[i] = Observation{Duration: 3000 * time.Second, TimedOut: true}
	}
	d, err = Choose(30, true, huge)
	if err != nil || !d.ClippedToMaximum || d.Seconds != MaximumSeconds {
		t.Fatalf("clipped decision = %+v, err=%v", d, err)
	}
}

func FuzzHILPolicyDeclaredAndChoose(f *testing.F) {
	f.Add("HIL_TIMEOUT_S=45\n", 45, true, int64(10), false)
	f.Add("export HIL_TIMEOUT_S=10\n", 0, false, int64(0), true)
	f.Add("if true; then\nHIL_TIMEOUT_S=90\nfi\n", 3600, true, int64(3500), true)

	f.Fuzz(func(t *testing.T, conf string, decl int, declFound bool, obsSec int64, timedOut bool) {
		if len(conf) <= 4096 {
			root := setupHILApp(t, "fuzz_app", conf)
			sec, found, err := declaredTimeout(root, "fuzz_app")
			if err == nil && found && (sec < 1 || sec > MaximumSeconds) {
				t.Fatalf("declaredTimeout returned out-of-range %d", sec)
			}
		}
		var obs []Observation
		if obsSec > 0 && obsSec <= MaximumSeconds {
			for i := 0; i < 5; i++ {
				obs = append(obs, Observation{Duration: time.Duration(obsSec) * time.Second, TimedOut: timedOut && i == 4})
			}
		}
		d, err := Choose(decl, declFound, obs)
		if err == nil && (d.Seconds < 1 || d.Seconds > MaximumSeconds) {
			t.Fatalf("Choose returned out-of-range %d", d.Seconds)
		}
	})
}
