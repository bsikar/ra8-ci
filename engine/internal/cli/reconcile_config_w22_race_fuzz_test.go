// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func TestCLIReconcileSurveyRenderingAndValidationRaceW22(t *testing.T) {
	sha := strings.Repeat("a", 40)

	// 1. Clean settled survey
	settled := reconcileReport{
		Commit:  sha,
		Mode:    "shadow",
		Settled: true,
		Tasks: []reconcileSurvey{
			{
				Task:     "zig-abi",
				Name:     "ra8-ci / zig-abi",
				Decision: decisionToken(github.PublishSettled),
				Published: []reconcileSurveyedRun{
					{ID: 101, Status: "completed", Conclusion: "success", Ours: true, Identifier: github.ExternalIDOurs.String()},
				},
			},
		},
	}
	var out bytes.Buffer
	if err := renderReconcileSurvey(&out, settled); err != nil {
		t.Fatalf("renderReconcileSurvey settled = %v", err)
	}
	if !strings.Contains(out.String(), "settled: every planned task is accounted for") || !strings.Contains(out.String(), "1 task, 0 to post") {
		t.Fatalf("unexpected settled output: %q", out.String())
	}

	// 2. Unsettled survey with conflicting task, contested standing, and unplanned standing
	unsettled := reconcileReport{
		Commit:    sha,
		Mode:      "required",
		Settled:   false,
		Conflict:  1,
		Unplanned: 1,
		Tasks: []reconcileSurvey{
			{
				Task:     "hil-smoke",
				Name:     "ra8-ci / hil-smoke",
				Decision: decisionToken(github.PublishConflicts),
				Published: []reconcileSurveyedRun{
					{ID: 201, Status: "completed", Conclusion: "failure", Ours: false, Identifier: github.ExternalIDForeign.String()},
				},
			},
		},
		ContestedStanding: []reconcileContestedStanding{
			{
				Identifier: github.ExternalIDForeign.String(),
				Runs:       []reconcileContestedRun{{ID: 201, Task: "hil-smoke", Name: "ra8-ci / hil-smoke"}},
			},
		},
		UnplannedRun: []reconcileUnplannedRun{
			{ID: 301, Name: "ra8-ci / retired", Mode: "shadow", Status: "completed", Ours: false, Identifier: github.ExternalIDAbsent.String()},
		},
		UnplannedStanding: []reconcileUnplannedStanding{
			{Identifier: github.ExternalIDAbsent.String(), Runs: []int64{301}},
		},
	}
	out.Reset()
	if err := renderReconcileSurvey(&out, unsettled); err != nil {
		t.Fatalf("renderReconcileSurvey unsettled = %v", err)
	}
	rendered := out.String()
	for _, want := range []string{
		"not settled: required publish on " + sha,
		"conflicting: hil-smoke (ra8-ci / hil-smoke)",
		"under a name we plan, foreign: #201 under ra8-ci / hil-smoke (hil-smoke)",
		"no task plans, absent: #301",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered survey missing %q:\n%s", want, rendered)
		}
	}

	// 3. Bounds & self-contradiction refusals write nothing
	tooMany := settled
	tooMany.Tasks = make([]reconcileSurvey, maxRenderedSurveyTasks+1)
	out.Reset()
	if err := renderReconcileSurvey(&out, tooMany); !errors.Is(err, errReconcilePageTooLarge) || out.Len() != 0 {
		t.Fatalf("oversized tasks = (%v, len=%d)", err, out.Len())
	}

	badSubject := settled
	badSubject.Commit = "   "
	out.Reset()
	if err := renderReconcileSurvey(&out, badSubject); !errors.Is(err, errReconcilePageInvalid) || out.Len() != 0 {
		t.Fatalf("bad subject = (%v, len=%d)", err, out.Len())
	}

	badMode := settled
	badMode.Mode = "   "
	if err := renderReconcileSurvey(&out, badMode); !errors.Is(err, errReconcilePageInvalid) {
		t.Fatalf("bad mode = %v", err)
	}

	badCounts := settled
	badCounts.Posting = 5
	if err := renderReconcileSurvey(&out, badCounts); !errors.Is(err, errReconcilePageInvalid) {
		t.Fatalf("bad counts = %v", err)
	}

	badOwnership := settled
	badOwnership.Tasks = []reconcileSurvey{
		{
			Task:      "zig-abi",
			Name:      "ra8-ci / zig-abi",
			Decision:  decisionToken(github.PublishSettled),
			Published: []reconcileSurveyedRun{{ID: 101, Ours: true, Identifier: github.ExternalIDForeign.String()}},
		},
	}
	if err := renderReconcileSurvey(&out, badOwnership); !errors.Is(err, errReconcilePageInvalid) {
		t.Fatalf("contradictory ownership = %v", err)
	}

	badStanding := unsettled
	badStanding.UnplannedStanding = nil
	if err := renderReconcileSurvey(&out, badStanding); !errors.Is(err, errReconcilePageInvalid) {
		t.Fatalf("missing unplanned standing = %v", err)
	}

	// excerptCheckRunSummary preserves valid UTF-8
	if s, cut := excerptCheckRunSummary("short"); cut || s != "short" {
		t.Fatalf("short excerpt = (%q, %v)", s, cut)
	}
	longUTF8 := strings.Repeat("a", maxReportedCheckRunSummary+25)
	if s, cut := excerptCheckRunSummary(longUTF8); !cut || len([]rune(s)) != maxReportedCheckRunSummary || !utf8.ValidString(s) {
		t.Fatalf("long excerpt = (runes=%d, cut=%v)", len([]rune(s)), cut)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			if err := renderReconcileSurvey(&buf, unsettled); err != nil {
				t.Errorf("concurrent renderReconcileSurvey: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestCLIControllerPolicyAndFallbackTiersRaceW22(t *testing.T) {
	// Legacy policy
	leg := controllerPolicyCfg{
		Repository:   "ra8-ci",
		WorkflowRefs: []string{"bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main"},
		Events:       []string{"pull_request"},
		JobNames:     []string{"gate"},
		Labels:       []string{"ra8-ci-linux"},
	}
	if _, err := leg.newPolicy("bsikar"); err != nil {
		t.Fatalf("legacy newPolicy = %v", err)
	}

	// WorkflowRules policy + mixed-field refusal
	rules := controllerPolicyCfg{
		Repository: "ra8-ci",
		WorkflowRules: []github.WorkflowRule{
			{WorkflowRef: "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main", Events: []string{"pull_request"}, JobNames: []string{"gate"}},
		},
		Labels: []string{"ra8-ci-linux"},
	}
	if _, err := rules.newPolicy("bsikar"); err != nil {
		t.Fatalf("workflow rules newPolicy = %v", err)
	}
	mixed := rules
	mixed.Events = []string{"push"}
	if _, err := mixed.newPolicy("bsikar"); err == nil {
		t.Fatal("mixed workflow_rules and events should fail")
	}

	// Fallback config tier resolution
	empty := controllerConfig{}
	if empty.hasFallbackConfig() || len(empty.resolvedFallbackTiers()) != 0 || empty.primaryFallbackConfigFile() != "" {
		t.Fatal("empty config should have no fallbacks")
	}
	single := controllerConfig{FallbackConfigFile: "/etc/ra8-ci/pve.json"}
	if !single.hasFallbackConfig() || single.primaryFallbackConfigFile() != "/etc/ra8-ci/pve.json" || len(single.fallbackConfigPaths()) != 1 {
		t.Fatal("single fallback config mismatch")
	}
	multi := controllerConfig{
		OverflowTiers: []controllerOverflowTierCfg{
			{ConfigFile: "/etc/ra8-ci/tier1.json", Priority: 1, MaxConcurrentVMs: 4},
			{ConfigFile: "/etc/ra8-ci/tier2.json", Priority: 2, MaxConcurrentVMs: 2},
		},
	}
	if !multi.hasFallbackConfig() || len(multi.resolvedFallbackTiers()) != 2 || multi.primaryFallbackConfigFile() != "/etc/ra8-ci/tier1.json" {
		t.Fatal("overflow tiers resolution mismatch")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = leg.newPolicy("bsikar")
			_ = multi.resolvedFallbackTiers()
			_ = multi.fallbackConfigPaths()
		}()
	}
	wg.Wait()
}

func FuzzCLIExcerptAndReconcileSurveyW22(f *testing.F) {
	f.Add("shadow", "zig-abi", "ra8-ci / zig-abi", "short summary")
	f.Add("bad-mode", "", "", strings.Repeat("x", 300))
	f.Add("", "", "", "")

	sha := strings.Repeat("a", 40)
	f.Fuzz(func(t *testing.T, mode, task, name, summary string) {
		ex, _ := excerptCheckRunSummary(summary)
		if utf8.ValidString(summary) && !utf8.ValidString(ex) {
			t.Fatalf("excerptCheckRunSummary broke UTF-8 validity")
		}
		var buf bytes.Buffer
		err := renderReconcileSurvey(&buf, reconcileReport{
			Commit:  sha,
			Mode:    mode,
			Settled: true,
			Tasks:   []reconcileSurvey{{Task: task, Name: name, Decision: decisionToken(github.PublishSettled)}},
		})
		if err != nil && buf.Len() != 0 {
			t.Fatalf("renderReconcileSurvey wrote %d bytes on error %v", buf.Len(), err)
		}
	})
}
