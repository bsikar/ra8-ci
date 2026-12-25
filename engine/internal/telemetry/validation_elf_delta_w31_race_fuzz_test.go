// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetry

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func validSampleW31() Sample {
	return Sample{
		Source: SourceFirmware,
		Target: "ek_ra8d2/blink",
		ELFSections: ELFSections{
			TextBytes:   12000,
			RodataBytes: 2000,
			DataBytes:   512,
			BSSBytes:    1024,
		},
		TestDurationMS:  420,
		EmulatorMIPS:    185.5,
		MCDCCoveragePct: 92.4,
		Provider:        "azure",
		CloudCostUSD:    0.12,
	}
}

func TestTelemetryValidationAndProviderTierW31(t *testing.T) {
	t.Parallel()

	if err := (ELFSections{TextBytes: -1}).Validate(); err == nil {
		t.Fatal("expected negative section size error")
	}
	if err := (ELFSections{TextBytes: 10, RodataBytes: 5, DataBytes: 2, FlashBytes: 99}).Validate(); err == nil {
		t.Fatal("expected flash total mismatch error")
	}
	if err := (ELFSections{DataBytes: 2, BSSBytes: 3, RAMBytes: 99}).Validate(); err == nil {
		t.Fatal("expected ram total mismatch error")
	}
	if err := (ELFSections{TextBytes: 10, RodataBytes: 5, DataBytes: 2, BSSBytes: 3, FlashBytes: 17, RAMBytes: 5}).Validate(); err != nil {
		t.Fatalf("expected valid sections, got %v", err)
	}

	s := validSampleW31()
	if err := s.Validate(); err != nil {
		t.Fatalf("valid sample failed: %v", err)
	}
	if s.ELFSections.FlashBytes != 14512 || s.ELFSections.RAMBytes != 1536 {
		t.Fatalf("unexpected totals: %+v", s.ELFSections)
	}

	badSamples := []struct {
		name string
		mut  func(*Sample)
	}{
		{"bad_source", func(x *Sample) { x.Source = "unknown" }},
		{"empty_target", func(x *Sample) { x.Target = "   " }},
		{"long_target", func(x *Sample) { x.Target = strings.Repeat("a", 129) }},
		{"long_elf_path", func(x *Sample) { x.ELFPath = strings.Repeat("b", 513) }},
		{"bad_sha", func(x *Sample) { x.ELFSHA256 = "NOTHEX" }},
		{"neg_section", func(x *Sample) { x.ELFSections.BSSBytes = -1 }},
		{"neg_dur", func(x *Sample) { x.TestDurationMS = -1 }},
		{"nan_mips", func(x *Sample) { x.EmulatorMIPS = math.NaN() }},
		{"inf_mips", func(x *Sample) { x.EmulatorMIPS = math.Inf(1) }},
		{"neg_mips", func(x *Sample) { x.EmulatorMIPS = -0.1 }},
		{"mcdc_over", func(x *Sample) { x.MCDCCoveragePct = 100.1 }},
		{"mcdc_nan", func(x *Sample) { x.MCDCCoveragePct = math.NaN() }},
		{"bad_provider", func(x *Sample) { x.Provider = "BAD PROVIDER!" }},
		{"neg_cost", func(x *Sample) { x.CloudCostUSD = -0.01 }},
		{"inf_cost", func(x *Sample) { x.CloudCostUSD = math.Inf(-1) }},
	}
	for _, tc := range badSamples {
		cand := validSampleW31()
		tc.mut(&cand)
		if err := cand.Validate(); err == nil {
			t.Fatalf("%s: expected validation error", tc.name)
		}
	}

	tiers := map[string]int{
		"azure":   1,
		"GCP":     2,
		"proxmox": 3,
		"hyperv":  4,
		"custom":  4,
	}
	for prov, want := range tiers {
		if got := ProviderTier(prov); got != want {
			t.Fatalf("ProviderTier(%q)=%d, want %d", prov, got, want)
		}
	}

	cost := PRCostSample{Provider: "gcp", VMRuns: 2, DurationSeconds: 90, CostUSD: 0.05}
	if err := cost.Validate(); err != nil || cost.Tier != 2 {
		t.Fatalf("unexpected cost validate: err=%v tier=%d", err, cost.Tier)
	}
	badCosts := []PRCostSample{
		{Provider: "bad prov!"},
		{Provider: "azure", Tier: 5},
		{Provider: "azure", Tier: 1, VMRuns: -1},
		{Provider: "azure", Tier: 1, DurationSeconds: -1},
		{Provider: "azure", Tier: 1, CostUSD: math.NaN()},
		{Provider: "azure", Tier: 1, CostUSD: -1},
	}
	for i, bc := range badCosts {
		if err := bc.Validate(); err == nil {
			t.Fatalf("badCosts[%d] unexpectedly passed", i)
		}
	}

	goodSHA := strings.Repeat("a", 40)
	req := IngestRequest{
		SchemaVersion: SchemaVersion,
		Repository:    "bsikar/ra8-firmware",
		Branch:        "dev",
		CommitSHA:     goodSHA,
		PRNumber:      12,
		WorkflowRunID: 99,
		Samples:       []Sample{validSampleW31()},
		PRCosts:       []PRCostSample{cost},
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("valid ingest request failed: %v", err)
	}

	badReqs := []func(*IngestRequest){
		func(r *IngestRequest) { r.SchemaVersion = 99 },
		func(r *IngestRequest) { r.Repository = "invalid-repo" },
		func(r *IngestRequest) { r.Branch = strings.Repeat("x", 256) },
		func(r *IngestRequest) { r.CommitSHA = "deadbeef" },
		func(r *IngestRequest) { r.PRNumber = -1 },
		func(r *IngestRequest) { r.WorkflowRunID = -1 },
		func(r *IngestRequest) { r.Samples = nil; r.PRCosts = nil },
		func(r *IngestRequest) { r.Samples = make([]Sample, 257) },
		func(r *IngestRequest) { r.PRCosts = make([]PRCostSample, 65) },
		func(r *IngestRequest) { r.Samples[0].Source = "nope" },
		func(r *IngestRequest) { r.PRCosts[0].CostUSD = -5 },
	}
	for i, mut := range badReqs {
		cp := req
		cp.Samples = append([]Sample(nil), req.Samples...)
		cp.PRCosts = append([]PRCostSample(nil), req.PRCosts...)
		mut(&cp)
		if err := cp.Validate(); err == nil {
			t.Fatalf("badReqs[%d] unexpectedly passed", i)
		}
	}
}

func TestTelemetryELFEmulatorCoverageAndDeltaW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()

	// ParseEmulatorReport fallback fields and error cases.
	if _, err := ParseEmulatorReport(filepath.Join(tmp, "missing.json")); err == nil {
		t.Fatal("expected missing emulator report error")
	}
	badJSON := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badJSON, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEmulatorReport(badJSON); err == nil {
		t.Fatal("expected malformed emulator report error")
	}
	em1 := filepath.Join(tmp, "em1.json")
	if err := os.WriteFile(em1, []byte(`{"target":"ra8d2","duration_ms":150,"mips":120.5,"mcdc_coverage_pct":88.2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep1, err := ParseEmulatorReport(em1)
	if err != nil || rep1.TestDurationMS != 150 || rep1.EmulatorMIPS != 120.5 {
		t.Fatalf("unexpected rep1: %+v err=%v", rep1, err)
	}
	em2 := filepath.Join(tmp, "em2.json")
	if err := os.WriteFile(em2, []byte(`{"total_duration_ms":275,"effective_mips":99.25}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep2, err := ParseEmulatorReport(em2)
	if err != nil || rep2.TestDurationMS != 275 || rep2.EmulatorMIPS != 99.25 {
		t.Fatalf("unexpected rep2: %+v err=%v", rep2, err)
	}

	// ParseCoverageReport edge cases.
	if _, err := ParseCoverageReport(filepath.Join(tmp, "missing.json")); err == nil {
		t.Fatal("expected missing coverage report error")
	}
	if _, err := ParseCoverageReport(badJSON); err == nil {
		t.Fatal("expected malformed coverage report error")
	}
	cov1 := filepath.Join(tmp, "cov1.json")
	if err := os.WriteFile(cov1, []byte(`{"coverage_pct":91.236}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pct, err := ParseCoverageReport(cov1)
	if err != nil || pct != 91.24 {
		t.Fatalf("cov1 got %v err=%v", pct, err)
	}
	cov2 := filepath.Join(tmp, "cov2.json")
	if err := os.WriteFile(cov2, []byte(`{"covered":3,"total":4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pct, err = ParseCoverageReport(cov2)
	if err != nil || pct != 75.0 {
		t.Fatalf("cov2 got %v err=%v", pct, err)
	}
	covBadCounts := filepath.Join(tmp, "cov_bad_counts.json")
	if err := os.WriteFile(covBadCounts, []byte(`{"covered":5,"total":4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCoverageReport(covBadCounts); err == nil {
		t.Fatal("expected invalid coverage counts error")
	}
	covOver := filepath.Join(tmp, "cov_over.json")
	if err := os.WriteFile(covOver, []byte(`{"mcdc_coverage_pct":101}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCoverageReport(covOver); err == nil {
		t.Fatal("expected >100 coverage error")
	}

	// InspectELF error cases (missing, directory, non-ELF).
	if _, _, err := InspectELF(filepath.Join(tmp, "missing.elf")); err == nil {
		t.Fatal("expected missing ELF error")
	}
	if _, _, err := InspectELF(tmp); err == nil {
		t.Fatal("expected directory ELF error")
	}
	if _, _, err := InspectELF(badJSON); err == nil {
		t.Fatal("expected invalid ELF magic error")
	}

	// EvaluateRegressions sorting, tie-breaking, and alert generation.
	t0 := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	basePt := Point{
		Repository:      "bsikar/ra8-firmware",
		Source:          SourceFirmware,
		Target:          "blink",
		CommitSHA:       strings.Repeat("1", 40),
		ELFSections:     ELFSections{TextBytes: 10000, DataBytes: 1000, BSSBytes: 1000, FlashBytes: 11000, RAMBytes: 2000},
		TestDurationMS:  1000,
		EmulatorMIPS:    200,
		CommitTimestamp: t0,
		RecordedAt:      t0,
	}
	headPt := Point{
		Repository:      "bsikar/ra8-firmware",
		Source:          SourceFirmware,
		Target:          "blink",
		CommitSHA:       strings.Repeat("2", 40),
		ELFSections:     ELFSections{TextBytes: 12000, DataBytes: 1200, BSSBytes: 1200, FlashBytes: 13200, RAMBytes: 2400},
		TestDurationMS:  1300,
		EmulatorMIPS:    150,
		CommitTimestamp: t0,
		RecordedAt:      t0.Add(time.Minute),
	}
	soloPt := Point{
		Repository: "bsikar/ra8-emulator",
		Source:     sourceEmulator,
		Target:     "core",
		CommitSHA:  strings.Repeat("3", 40),
	}
	alerts := EvaluateRegressions([]Point{headPt, soloPt, basePt})
	if len(alerts) != 4 {
		t.Fatalf("expected 4 regression alerts (flash, ram, mips, duration), got %d: %+v", len(alerts), alerts)
	}
	if pctDecrease(0, 10) != 0 || pctIncrease(0, 10) != 0 {
		t.Fatal("zero base should return 0 percent change")
	}

	// BuildDeltaReport + RenderMarkdown branches (empty, PR=0, PR>0, shortSHA, alerts).
	emptyRep := BuildDeltaReport("bsikar/ra8-ci", "", "", 0, nil, nil)
	mdEmpty := emptyRep.RenderMarkdown()
	if !strings.Contains(mdEmpty, "No matching telemetry targets") || !strings.Contains(mdEmpty, "(vs `dev`)") {
		t.Fatalf("unexpected empty markdown:\n%s", mdEmpty)
	}
	if shortSHA("") != "--" || shortSHA("abc123") != "abc123" || shortSHA(strings.Repeat("f", 20)) != strings.Repeat("f", 12) {
		t.Fatal("unexpected shortSHA behavior")
	}
	if fallbackStr("   ", "dev") != "dev" || fallbackStr("main", "dev") != "main" {
		t.Fatal("unexpected fallbackStr behavior")
	}
	fullRep := BuildDeltaReport("bsikar/ra8-firmware", "main", "feat/w31", 42, []Point{basePt}, []Point{headPt})
	if !fullRep.HasAlerts || len(fullRep.Targets) != 1 || len(fullRep.Targets[0].AlertReasons) != 4 {
		t.Fatalf("unexpected delta report: %+v", fullRep)
	}
	mdFull := fullRep.RenderMarkdown()
	if !strings.Contains(mdFull, "PR #42 vs `main`") || !strings.Contains(mdFull, "ALERT:") {
		t.Fatalf("unexpected full markdown:\n%s", mdFull)
	}
}

func TestTelemetryConcurrentRaceW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	emPath := filepath.Join(tmp, "em.json")
	if err := os.WriteFile(emPath, []byte(`{"duration_ms":80,"mips":140.2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	covPath := filepath.Join(tmp, "cov.json")
	if err := os.WriteFile(covPath, []byte(`{"covered":9,"total":10}`), 0o600); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				s := validSampleW31()
				if err := s.Validate(); err != nil {
					t.Errorf("worker %d validate failed: %v", id, err)
					return
				}
				if _, err := ParseEmulatorReport(emPath); err != nil {
					t.Errorf("worker %d emulator report failed: %v", id, err)
					return
				}
				if _, err := ParseCoverageReport(covPath); err != nil {
					t.Errorf("worker %d coverage report failed: %v", id, err)
					return
				}
				now := time.Now().UTC()
				b := Point{Repository: "bsikar/ra8-firmware", Source: SourceFirmware, Target: "app", CommitSHA: strings.Repeat("a", 40), ELFSections: ELFSections{FlashBytes: 1000, RAMBytes: 200}, CommitTimestamp: now}
				h := Point{Repository: "bsikar/ra8-firmware", Source: SourceFirmware, Target: "app", CommitSHA: strings.Repeat("b", 40), ELFSections: ELFSections{FlashBytes: 1100, RAMBytes: 220}, CommitTimestamp: now.Add(time.Second)}
				_ = EvaluateRegressions([]Point{b, h})
				_ = BuildDeltaReport("bsikar/ra8-firmware", "dev", "feat/w31", id+1, []Point{b}, []Point{h}).RenderMarkdown()
			}
		}(i)
	}
	wg.Wait()
}

func FuzzTelemetryValidateAndDeltaW31(f *testing.F) {
	f.Add("firmware", "ek_ra8d2/blink", "azure", int64(1000), int64(1200), 100.0, 85.0)
	f.Add("emulator", "core", "gcp", int64(0), int64(500), 200.5, 99.9)
	f.Add("bad", "", "proxmox", int64(-1), int64(10), -5.0, 120.0)

	f.Fuzz(func(t *testing.T, src, target, provider string, baseFlash, headFlash int64, mips, mcdc float64) {
		_ = ProviderTier(provider)
		s := Sample{
			Source:          src,
			Target:          target,
			ELFSections:     ELFSections{TextBytes: baseFlash},
			TestDurationMS:  headFlash,
			EmulatorMIPS:    mips,
			MCDCCoveragePct: mcdc,
			Provider:        provider,
		}
		_ = s.Validate()
		c := PRCostSample{Provider: provider, VMRuns: int(baseFlash % 10), DurationSeconds: headFlash, CostUSD: mips}
		_ = c.Validate()
		if baseFlash >= 0 && headFlash >= 0 {
			b := Point{Repository: "bsikar/ra8-firmware", Source: SourceFirmware, Target: "t", CommitSHA: strings.Repeat("a", 40), ELFSections: ELFSections{TextBytes: baseFlash}}
			h := Point{Repository: "bsikar/ra8-firmware", Source: SourceFirmware, Target: "t", CommitSHA: strings.Repeat("b", 40), ELFSections: ELFSections{TextBytes: headFlash}}
			_ = BuildDeltaReport("bsikar/ra8-firmware", "", "feat/w31", 1, []Point{b}, []Point{h}).RenderMarkdown()
		}
	})
}
