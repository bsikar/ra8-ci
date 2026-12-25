// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
)

func TestStoreHILObservationsAndTimingEvidenceRaceW33(t *testing.T) {
	sha64 := strings.Repeat("a", 64)
	obs := hilObservationRows{
		{Duration: 15 * time.Second},
		{Duration: 22 * time.Second},
	}
	gotObs, err := obs.Observations(context.Background(), hilspec.Workload{})
	if err != nil || len(gotObs) != 2 || gotObs[1].Duration != 22*time.Second {
		t.Fatalf("hilObservationRows.Observations = (%+v, %v)", gotObs, err)
	}

	def := catalog.HILTask{
		BoardID:             "ek-ra8d2",
		BoardModel:          "ek-ra8d2",
		ManifestPath:        "examples/ek_ra8d2/blink/hil.conf",
		ProgramFamily:       "blink",
		Mode:                string(hilspec.ModeUARTScrape),
		ObservationStep:     "hil",
		FlashRestoreSeconds: 15,
	}
	validWorkload := hilspec.Workload{
		ManifestPath:    def.ManifestPath,
		BoardModel:      def.BoardModel,
		FixtureRevision: "rev-1",
		ProfileSHA256:   sha64,
		ProgramFamily:   def.ProgramFamily,
		Mode:            hilspec.ModeUARTScrape,
	}
	validDecision := hilspec.Decision{
		Source:            "observed",
		ValidityWindow:    30 * time.Second,
		FlashRestoreBound: 15 * time.Second,
		SafetyMaximum:     120 * time.Second,
		Samples:           5,
		RejectedRows:      0,
	}

	// All 6 supported hilspec modes must validate.
	for _, mode := range []hilspec.Mode{
		hilspec.ModeAlive,
		hilspec.ModeUARTScrape,
		hilspec.ModeRTTScrape,
		hilspec.ModeJLinkMemprobe,
		hilspec.ModeEthernetTCP,
		hilspec.ModeC6CameraLivestream,
	} {
		w := validWorkload
		w.Mode = mode
		if !validHILWorkload(w) {
			t.Errorf("validHILWorkload(%q) = false, want true", mode)
		}
	}

	// Invalid workload cases.
	badWorkloads := []hilspec.Workload{
		{},
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "examples/ek_ra8d2//hil.conf"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "examples/ek_ra8d2/other.conf"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "other/ek_ra8d2/hil.conf"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "examples/../hil.conf"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "examples\\ek_ra8d2\\hil.conf"; return w }(),
		func() hilspec.Workload {
			w := validWorkload
			w.ManifestPath = "examples/" + strings.Repeat("a", 510) + "/hil.conf"
			return w
		}(),
		func() hilspec.Workload { w := validWorkload; w.BoardModel = " ek-ra8d2 "; return w }(),
		func() hilspec.Workload { w := validWorkload; w.BoardModel = strings.Repeat("b", 129); return w }(),
		func() hilspec.Workload { w := validWorkload; w.FixtureRevision = ""; return w }(),
		func() hilspec.Workload { w := validWorkload; w.FixtureRevision = " rev-1"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ProfileSHA256 = "not-a-sha"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ProgramFamily = "blink "; return w }(),
		func() hilspec.Workload { w := validWorkload; w.Mode = hilspec.Mode("bogus"); return w }(),
	}
	for i, w := range badWorkloads {
		if validHILWorkload(w) {
			t.Errorf("badWorkloads[%d] accepted: %+v", i, w)
		}
	}

	// Valid evidence across all 4 decision sources.
	for _, tc := range []struct {
		source  string
		samples int
		want    bool
	}{
		{"default", 0, true},
		{"default", 4, true},
		{"default", 5, false},
		{"hil.conf", 2, true},
		{"hil.conf", 5, false},
		{"observed", 5, true},
		{"observed", 4, false},
		{"observed-capped", 10, true},
		{"observed-capped", 4, false},
		{"unknown", 5, false},
	} {
		ev := HILTimingEvidence{Workload: validWorkload, Decision: validDecision}
		ev.Decision.Source = tc.source
		ev.Decision.Samples = tc.samples
		if got := validateHILTimingEvidence(ev, def, 120); got != tc.want {
			t.Errorf("validateHILTimingEvidence(source=%q, samples=%d) = %v, want %v", tc.source, tc.samples, got, tc.want)
		}
	}

	// Boundary rejections on evidence.
	badEvidence := []struct {
		name   string
		mutate func(*HILTimingEvidence)
		maxSec int
	}{
		{"bad_manifest", func(e *HILTimingEvidence) { e.Workload.ManifestPath = "examples/other/hil.conf" }, 120},
		{"bad_model", func(e *HILTimingEvidence) { e.Workload.BoardModel = "other" }, 120},
		{"bad_family", func(e *HILTimingEvidence) { e.Workload.ProgramFamily = "other" }, 120},
		{"bad_mode", func(e *HILTimingEvidence) { e.Workload.Mode = hilspec.ModeAlive }, 120},
		{"zero_max_sec", func(*HILTimingEvidence) {}, 0},
		{"zero_window", func(e *HILTimingEvidence) { e.Decision.ValidityWindow = 0 }, 120},
		{"subsecond_window", func(e *HILTimingEvidence) { e.Decision.ValidityWindow = 1500 * time.Millisecond }, 120},
		{"window_over_max", func(e *HILTimingEvidence) { e.Decision.ValidityWindow = 121 * time.Second }, 120},
		{"flash_mismatch", func(e *HILTimingEvidence) { e.Decision.FlashRestoreBound = 10 * time.Second }, 120},
		{"safety_below_window", func(e *HILTimingEvidence) { e.Decision.SafetyMaximum = 20 * time.Second }, 120},
		{"safety_over_hour", func(e *HILTimingEvidence) { e.Decision.SafetyMaximum = time.Hour + time.Second }, 120},
		{"neg_samples", func(e *HILTimingEvidence) { e.Decision.Samples = -1 }, 120},
		{"huge_samples", func(e *HILTimingEvidence) { e.Decision.Samples = 10001 }, 120},
		{"neg_rejected", func(e *HILTimingEvidence) { e.Decision.RejectedRows = -1 }, 120},
		{"huge_rejected", func(e *HILTimingEvidence) { e.Decision.RejectedRows = 10001 }, 120},
	}
	for _, tc := range badEvidence {
		ev := HILTimingEvidence{Workload: validWorkload, Decision: validDecision}
		tc.mutate(&ev)
		if validateHILTimingEvidence(ev, def, tc.maxSec) {
			t.Errorf("validateHILTimingEvidence(%s) = true, want false", tc.name)
		}
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ev := HILTimingEvidence{Workload: validWorkload, Decision: validDecision}
			for i := 0; i < 60; i++ {
				if !validHILWorkload(ev.Workload) || !validateHILTimingEvidence(ev, def, 120) {
					t.Errorf("goroutine %d iter %d: valid HIL timing rejected", id, i)
					return
				}
				rows, rerr := obs.Observations(context.Background(), ev.Workload)
				if rerr != nil || len(rows) != 2 {
					t.Errorf("goroutine %d iter %d: Observations = (%d, %v)", id, i, len(rows), rerr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func loadIntegrationCatalogW33(tb testing.TB) *catalog.Catalog {
	tb.Helper()
	raw, err := os.ReadFile("../../examples/integration/catalog.json")
	if err != nil {
		tb.Fatalf("read integration catalog: %v", err)
	}
	canonical, err := catalog.CanonicalJSON(raw)
	if err != nil {
		tb.Fatalf("canonical catalog: %v", err)
	}
	cat, err := catalog.Parse(raw, fmt.Sprintf("%x", sha256.Sum256(canonical)))
	if err != nil {
		tb.Fatalf("parse catalog: %v", err)
	}
	return cat
}

func TestStoreDispatchArgumentsReaperReservationRaceW33(t *testing.T) {
	cat := loadIntegrationCatalogW33(t)
	sampleTask, foundTask := cat.Task("self-check")
	if !foundTask {
		t.Fatal("expected at least one non-HIL argumentless task in embedded catalog")
	}

	// checkedAssignableArguments: empty JSON object accepted.
	if persisted, err := checkedAssignableArguments([]byte(`{}`), sampleTask); err != nil || len(persisted.Args) != 0 || len(persisted.Values) != 0 {
		t.Fatalf("checkedAssignableArguments({}) = (%+v, %v)", persisted, err)
	}
	// Empty/malformed/unknown-field/trailing JSON rejected.
	for i, raw := range [][]byte{
		nil,
		[]byte("   "),
		[]byte("{invalid"),
		[]byte(`{"unknown":1}`),
		[]byte(`{}{}`),
	} {
		if _, err := checkedAssignableArguments(raw, sampleTask); err == nil {
			t.Errorf("checkedAssignableArguments bad[%d] (%q) succeeded", i, raw)
		}
	}

	// Bound arguments or named values must be rejected on outbound assignments.
	argTask := sampleTask
	argTask.ArgsSchema = catalog.ArgsSchema{Flags: []string{"verbose"}}
	boundArgv, berr := argTask.BindArguments(map[string]string{"verbose": "true"})
	if berr != nil {
		t.Fatalf("BindArguments: %v", berr)
	}
	boundRaw, err := json.Marshal(persistedArguments{
		Args:   boundArgv,
		Values: map[string]string{"verbose": "true"},
	})
	if err != nil {
		t.Fatalf("marshal bound args: %v", err)
	}
	if _, err := checkedAssignableArguments(boundRaw, argTask); err == nil || !strings.Contains(err.Error(), "carries") {
		t.Fatalf("checkedAssignableArguments with bound args = %v, want carries error", err)
	}

	// retryable & reapedTaskState.
	digest := cat.Digest()
	if retryable(cat, "no-such-task-w33", digest, 0) {
		t.Fatal("retryable accepted unknown task")
	}
	if retryable(cat, sampleTask.Name, strings.Repeat("0", 64), 0) {
		t.Fatal("retryable accepted mismatched catalog digest")
	}
	wantRetry := sampleTask.Retry.MaxAttempts > 1
	if got := retryable(cat, sampleTask.Name, digest, 1); got != wantRetry {
		t.Fatalf("retryable(attempt=1) = %v, want %v (max=%d)", got, wantRetry, sampleTask.Retry.MaxAttempts)
	}
	if retryable(cat, sampleTask.Name, digest, sampleTask.Retry.MaxAttempts) {
		t.Fatal("retryable accepted attempt == MaxAttempts")
	}
	if reapedTaskState(true) != "scheduled" || reapedTaskState(false) != "lost" {
		t.Fatal("reapedTaskState returned unexpected state")
	}

	// agentIdentity.canWriteReservation matrix.
	resID, _ := NewID()
	goodAgent := agentIdentity{
		ID:                      "agent-w33",
		HostClass:               "linux-vm",
		OS:                      "linux",
		EnrollmentReservationID: resID,
		IsolatedWorktree:        true,
	}
	if !goodAgent.canWriteReservation(resID) {
		t.Fatal("goodAgent.canWriteReservation = false")
	}
	for i, bad := range []struct {
		agent agentIdentity
		res   string
	}{
		{goodAgent, ""},
		{goodAgent, "other-res"},
		{func() agentIdentity { a := goodAgent; a.HostClass = "windows-vm"; return a }(), resID},
		{func() agentIdentity { a := goodAgent; a.OS = "darwin"; return a }(), resID},
		{func() agentIdentity { a := goodAgent; a.IsolatedWorktree = false; return a }(), resID},
	} {
		if bad.agent.canWriteReservation(bad.res) {
			t.Errorf("canWriteReservation bad[%d] = true", i)
		}
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				if _, aerr := checkedAssignableArguments([]byte(`{}`), sampleTask); aerr != nil {
					t.Errorf("g=%d i=%d: checkedAssignableArguments err=%v", id, i, aerr)
					return
				}
				_ = retryable(cat, sampleTask.Name, digest, i%4)
				if !goodAgent.canWriteReservation(resID) {
					t.Errorf("g=%d i=%d: canWriteReservation false", id, i)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzValidHILWorkloadW33(f *testing.F) {
	sha64 := strings.Repeat("b", 64)
	f.Add("examples/ek_ra8d2/blink/hil.conf", "ek-ra8d2", "rev-1", sha64, "blink", string(hilspec.ModeAlive))
	f.Add("examples/../escape/hil.conf", "ek-ra8d2", "rev-1", sha64, "blink", string(hilspec.ModeUARTScrape))
	f.Add("examples/a\\b/hil.conf", " ek ", "rev-1", "deadbeef", "fam", "unknown")
	f.Add("", "", "", "", "", "")

	f.Fuzz(func(t *testing.T, manifest, model, rev, sha, fam, mode string) {
		w := hilspec.Workload{
			ManifestPath:    manifest,
			BoardModel:      model,
			FixtureRevision: rev,
			ProfileSHA256:   sha,
			ProgramFamily:   fam,
			Mode:            hilspec.Mode(mode),
		}
		ok := validHILWorkload(w)
		if ok {
			if strings.Contains(manifest, "..") || strings.Contains(manifest, "\\") || !strings.HasPrefix(manifest, "examples/") {
				t.Fatalf("validHILWorkload accepted unsafe manifest %q", manifest)
			}
			if len(sha) != 64 {
				t.Fatalf("validHILWorkload accepted non-64 sha %q", sha)
			}
		}
	})
}

func FuzzCheckedAssignableArgumentsW33(f *testing.F) {
	cat := loadIntegrationCatalogW33(f)
	baseTask, ok := cat.Task("self-check")
	if !ok {
		f.Fatal("missing self-check task")
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"argv":["--flag"]}`))
	f.Add([]byte(`{"values":{"k":"v"}}`))
	f.Add([]byte(`{"extra":true}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := checkedAssignableArguments(raw, baseTask)
		if err == nil && (len(p.Args) != 0 || len(p.Values) != 0) {
			t.Fatalf("checkedAssignableArguments returned non-empty args/values: %+v", p)
		}
	})
}
