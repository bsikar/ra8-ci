// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package prreport formats and publishes deterministic pull-request summary
// comments covering test failures, flash/RAM binary-size deltas, and
// benchmark regressions.
package prreport

import (
	"fmt"
	"math"
	"strings"
)

// CommentMarker uniquely identifies bot-managed PR report comments so updates
// edit the existing comment in place instead of creating duplicates.
const CommentMarker = "<!-- ra8-ci-pr-report -->"

const (
	defaultBloatThresholdPct      = 5.0
	defaultRegressionThresholdPct = 10.0
)

// TestFailure describes one failed test or CI suite.
type TestFailure struct {
	Suite       string `json:"suite"`
	Name        string `json:"name"`
	ExitCode    int    `json:"exit_code"`
	Summary     string `json:"summary"`
	LogExcerpt  string `json:"log_excerpt,omitempty"`
	ArtifactURL string `json:"artifact_url,omitempty"`
}

// SectionSizes records ELF section byte sizes for a firmware or binary target.
type SectionSizes struct {
	Text   int64 `json:"text"`
	Rodata int64 `json:"rodata"`
	Data   int64 `json:"data"`
	BSS    int64 `json:"bss"`
}

// FlashBytes returns total flash occupancy (.text + .rodata + .data).
func (s SectionSizes) FlashBytes() int64 {
	return s.Text + s.Rodata + s.Data
}

// RAMBytes returns static RAM occupancy (.data + .bss).
func (s SectionSizes) RAMBytes() int64 {
	return s.Data + s.BSS
}

// BinarySizeDelta compares baseline vs PR ELF section sizes.
type BinarySizeDelta struct {
	Target            string       `json:"target"`
	Board             string       `json:"board,omitempty"`
	Baseline          SectionSizes `json:"baseline"`
	Current           SectionSizes `json:"current"`
	BloatThresholdPct float64      `json:"bloat_threshold_pct,omitempty"`
}

// DeltaSummary captures exact byte and percentage changes for Flash and RAM.
type DeltaSummary struct {
	FlashDeltaBytes int64   `json:"flash_delta_bytes"`
	FlashDeltaPct   float64 `json:"flash_delta_pct"`
	RAMDeltaBytes   int64   `json:"ram_delta_bytes"`
	RAMDeltaPct     float64 `json:"ram_delta_pct"`
	FlashBloat      bool    `json:"flash_bloat"`
	RAMBloat        bool    `json:"ram_bloat"`
}

// ComputeDelta calculates Flash and RAM deltas and bloat alerts.
func (d BinarySizeDelta) ComputeDelta() DeltaSummary {
	threshold := d.BloatThresholdPct
	if threshold <= 0 {
		threshold = defaultBloatThresholdPct
	}
	baseFlash := d.Baseline.FlashBytes()
	curFlash := d.Current.FlashBytes()
	flashDiff := curFlash - baseFlash
	flashPct := pctDelta(baseFlash, curFlash)

	baseRAM := d.Baseline.RAMBytes()
	curRAM := d.Current.RAMBytes()
	ramDiff := curRAM - baseRAM
	ramPct := pctDelta(baseRAM, curRAM)

	return DeltaSummary{
		FlashDeltaBytes: flashDiff,
		FlashDeltaPct:   flashPct,
		RAMDeltaBytes:   ramDiff,
		RAMDeltaPct:     ramPct,
		FlashBloat:      flashPct > threshold,
		RAMBloat:        ramPct > threshold,
	}
}

// BenchmarkRegression captures a single benchmark comparison against baseline.
type BenchmarkRegression struct {
	Name                   string  `json:"name"`
	Unit                   string  `json:"unit"`
	HigherIsBetter         bool    `json:"higher_is_better"`
	Baseline               float64 `json:"baseline"`
	Current                float64 `json:"current"`
	RegressionThresholdPct float64 `json:"regression_threshold_pct,omitempty"`
}

// EvaluateBenchmark computes the signed percent change and whether it regressed.
func (b BenchmarkRegression) EvaluateBenchmark() (deltaPct float64, regressed bool) {
	threshold := b.RegressionThresholdPct
	if threshold <= 0 {
		threshold = defaultRegressionThresholdPct
	}
	if b.Baseline == 0 {
		return 0, false
	}
	deltaPct = ((b.Current - b.Baseline) / math.Abs(b.Baseline)) * 100.0
	if b.HigherIsBetter {
		regressed = deltaPct < -threshold
	} else {
		regressed = deltaPct > threshold
	}
	return deltaPct, regressed
}

// Report aggregates all PR verification findings rendered into a PR comment.
type Report struct {
	Repository           string                `json:"repository"`
	PRNumber             int                   `json:"pr_number"`
	CommitSHA            string                `json:"commit_sha"`
	BaseBranch           string                `json:"base_branch,omitempty"`
	RunID                string                `json:"run_id,omitempty"`
	RunURL               string                `json:"run_url,omitempty"`
	TestFailures         []TestFailure         `json:"test_failures,omitempty"`
	BinarySizeDeltas     []BinarySizeDelta     `json:"binary_size_deltas,omitempty"`
	BenchmarkRegressions []BenchmarkRegression `json:"benchmark_regressions,omitempty"`
}

// HasRegressionsOrFailures reports whether any test failed, binary size bloated,
// or benchmark regressed beyond thresholds.
func (r Report) HasRegressionsOrFailures() bool {
	if len(r.TestFailures) > 0 {
		return true
	}
	for _, d := range r.BinarySizeDeltas {
		s := d.ComputeDelta()
		if s.FlashBloat || s.RAMBloat {
			return true
		}
	}
	for _, b := range r.BenchmarkRegressions {
		if _, reg := b.EvaluateBenchmark(); reg {
			return true
		}
	}
	return false
}

// RenderMarkdown produces a deterministic, idempotent Markdown PR summary.
func RenderMarkdown(r Report) string {
	var b strings.Builder
	b.WriteString(CommentMarker + "\n")

	status := "PASS"
	if len(r.TestFailures) > 0 {
		status = "FAIL"
	} else if r.HasRegressionsOrFailures() {
		status = "WARN"
	}

	fmt.Fprintf(&b, "## ra8-ci PR Report: %s\n\n", status)
	if r.CommitSHA != "" {
		shortSHA := r.CommitSHA
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		fmt.Fprintf(&b, "- **Commit:** `%s`", shortSHA)
		if r.BaseBranch != "" {
			fmt.Fprintf(&b, " (vs `%s`)", r.BaseBranch)
		}
		b.WriteString("\n")
	}
	if r.RunID != "" {
		if r.RunURL != "" {
			fmt.Fprintf(&b, "- **Run:** [%s](%s)\n", r.RunID, r.RunURL)
		} else {
			fmt.Fprintf(&b, "- **Run:** `%s`\n", r.RunID)
		}
	}
	b.WriteString("\n")

	b.WriteString("### Test Failures\n")
	if len(r.TestFailures) == 0 {
		b.WriteString("All test suites passed.\n\n")
	} else {
		b.WriteString("| Suite | Test | Exit | Summary |\n")
		b.WriteString("| --- | --- | ---: | --- |\n")
		for _, f := range r.TestFailures {
			summary := strings.ReplaceAll(strings.TrimSpace(f.Summary), "|", "\\|")
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | %s |\n", f.Suite, f.Name, f.ExitCode, summary)
		}
		b.WriteString("\n")
		for _, f := range r.TestFailures {
			if strings.TrimSpace(f.LogExcerpt) == "" {
				continue
			}
			excerpt := strings.TrimSpace(f.LogExcerpt)
			if len(excerpt) > 1024 {
				excerpt = excerpt[:1024] + "\n...(truncated)"
			}
			fmt.Fprintf(&b, "<details><summary>Log excerpt: %s / %s</summary>\n\n```text\n%s\n```\n</details>\n\n",
				f.Suite, f.Name, excerpt)
		}
	}

	b.WriteString("### Flash & RAM Binary-Size Deltas\n")
	if len(r.BinarySizeDeltas) == 0 {
		b.WriteString("No binary-size telemetry reported.\n\n")
	} else {
		b.WriteString("| Target | Board | Flash (B) | Flash Delta | RAM (B) | RAM Delta | Status |\n")
		b.WriteString("| --- | --- | ---: | ---: | ---: | ---: | --- |\n")
		for _, d := range r.BinarySizeDeltas {
			s := d.ComputeDelta()
			rowStatus := "ok"
			if s.FlashBloat || s.RAMBloat {
				rowStatus = "BLOAT"
			}
			board := d.Board
			if board == "" {
				board = "-"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | %s | %d | %s | %s |\n",
				d.Target,
				board,
				d.Current.FlashBytes(),
				formatSignedDelta(s.FlashDeltaBytes, s.FlashDeltaPct),
				d.Current.RAMBytes(),
				formatSignedDelta(s.RAMDeltaBytes, s.RAMDeltaPct),
				rowStatus,
			)
		}
		b.WriteString("\n")
	}

	b.WriteString("### Benchmark Regressions\n")
	if len(r.BenchmarkRegressions) == 0 {
		b.WriteString("No benchmark comparisons reported.\n")
	} else {
		b.WriteString("| Benchmark | Baseline | Current | Delta | Status |\n")
		b.WriteString("| --- | ---: | ---: | ---: | --- |\n")
		for _, bm := range r.BenchmarkRegressions {
			deltaPct, reg := bm.EvaluateBenchmark()
			bmStatus := "ok"
			if reg {
				bmStatus = "REGRESSION"
			}
			fmt.Fprintf(&b, "| `%s` | %.2f %s | %.2f %s | %+.2f%% | %s |\n",
				bm.Name, bm.Baseline, bm.Unit, bm.Current, bm.Unit, deltaPct, bmStatus)
		}
	}

	return b.String()
}

func pctDelta(baseline, current int64) float64 {
	if baseline <= 0 {
		return 0
	}
	return (float64(current-baseline) / float64(baseline)) * 100.0
}

func formatSignedDelta(diff int64, pct float64) string {
	return fmt.Sprintf("%+d B (%+.2f%%)", diff, pct)
}
