// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetry

import (
	"fmt"
	"sort"
	"strings"
)

// DeltaTarget captures exact PR-vs-base diffs for a single (source, target) pair.
type DeltaTarget struct {
	Source               string   `json:"source"`
	Target               string   `json:"target"`
	BaseCommitSHA        string   `json:"base_commit_sha,omitempty"`
	HeadCommitSHA        string   `json:"head_commit_sha,omitempty"`
	BaseTextBytes        int64    `json:"base_text_bytes"`
	HeadTextBytes        int64    `json:"head_text_bytes"`
	DeltaTextBytes       int64    `json:"delta_text_bytes"`
	BaseRodataBytes      int64    `json:"base_rodata_bytes"`
	HeadRodataBytes      int64    `json:"head_rodata_bytes"`
	DeltaRodataBytes     int64    `json:"delta_rodata_bytes"`
	BaseDataBytes        int64    `json:"base_data_bytes"`
	HeadDataBytes        int64    `json:"head_data_bytes"`
	DeltaDataBytes       int64    `json:"delta_data_bytes"`
	BaseBSSBytes         int64    `json:"base_bss_bytes"`
	HeadBSSBytes         int64    `json:"head_bss_bytes"`
	DeltaBSSBytes        int64    `json:"delta_bss_bytes"`
	BaseFlashBytes       int64    `json:"base_flash_bytes"`
	HeadFlashBytes       int64    `json:"head_flash_bytes"`
	DeltaFlashBytes      int64    `json:"delta_flash_bytes"`
	DeltaFlashPct        float64  `json:"delta_flash_pct"`
	BaseRAMBytes         int64    `json:"base_ram_bytes"`
	HeadRAMBytes         int64    `json:"head_ram_bytes"`
	DeltaRAMBytes        int64    `json:"delta_ram_bytes"`
	DeltaRAMPct          float64  `json:"delta_ram_pct"`
	BaseTestDurationMS   int64    `json:"base_test_duration_ms"`
	HeadTestDurationMS   int64    `json:"head_test_duration_ms"`
	DeltaTestDurationMS  int64    `json:"delta_test_duration_ms"`
	DeltaTestDurationPct float64  `json:"delta_test_duration_pct"`
	BaseEmulatorMIPS     float64  `json:"base_emulator_mips"`
	HeadEmulatorMIPS     float64  `json:"head_emulator_mips"`
	DeltaEmulatorMIPS    float64  `json:"delta_emulator_mips"`
	DeltaEmulatorMIPSPct float64  `json:"delta_emulator_mips_pct"`
	BaseMCDCCoveragePct  float64  `json:"base_mcdc_coverage_pct"`
	HeadMCDCCoveragePct  float64  `json:"head_mcdc_coverage_pct"`
	DeltaMCDCCoveragePP  float64  `json:"delta_mcdc_coverage_pp"`
	AlertReasons         []string `json:"alert_reasons,omitempty"`
}

// DeltaReport is the deterministic PR-vs-dev delta report.
type DeltaReport struct {
	Repository      string        `json:"repository"`
	BaseBranch      string        `json:"base_branch"`
	BaseCommitSHA   string        `json:"base_commit_sha,omitempty"`
	HeadBranch      string        `json:"head_branch,omitempty"`
	HeadCommitSHA   string        `json:"head_commit_sha,omitempty"`
	PRNumber        int           `json:"pr_number,omitempty"`
	TotalFlashDelta int64         `json:"total_flash_delta_bytes"`
	TotalRAMDelta   int64         `json:"total_ram_delta_bytes"`
	TotalDurDeltaMS int64         `json:"total_duration_delta_ms"`
	HasAlerts       bool          `json:"has_alerts"`
	Targets         []DeltaTarget `json:"targets"`
}

// BuildDeltaReport deterministically compares head (PR) points against base (dev)
// points for matching (source, target) pairs.
func BuildDeltaReport(repo, baseBranch, headBranch string, prNumber int, basePoints, headPoints []Point) DeltaReport {
	type key struct{ source, target string }
	baseMap := make(map[key]Point, len(basePoints))
	headMap := make(map[key]Point, len(headPoints))
	allKeysMap := make(map[key]struct{})

	for _, p := range basePoints {
		k := key{p.Source, p.Target}
		baseMap[k] = p
		allKeysMap[k] = struct{}{}
	}
	for _, p := range headPoints {
		k := key{p.Source, p.Target}
		headMap[k] = p
		allKeysMap[k] = struct{}{}
	}

	keys := make([]key, 0, len(allKeysMap))
	for k := range allKeysMap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].source != keys[j].source {
			return keys[i].source < keys[j].source
		}
		return keys[i].target < keys[j].target
	})

	rep := DeltaReport{
		Repository: repo,
		BaseBranch: baseBranch,
		HeadBranch: headBranch,
		PRNumber:   prNumber,
		Targets:    make([]DeltaTarget, 0, len(keys)),
	}
	for _, k := range keys {
		b := baseMap[k]
		h := headMap[k]
		if rep.BaseCommitSHA == "" && b.CommitSHA != "" {
			rep.BaseCommitSHA = b.CommitSHA
		}
		if rep.HeadCommitSHA == "" && h.CommitSHA != "" {
			rep.HeadCommitSHA = h.CommitSHA
		}
		dt := computeDeltaTarget(k.source, k.target, b, h)
		if len(dt.AlertReasons) > 0 {
			rep.HasAlerts = true
		}
		rep.TotalFlashDelta += dt.DeltaFlashBytes
		rep.TotalRAMDelta += dt.DeltaRAMBytes
		rep.TotalDurDeltaMS += dt.DeltaTestDurationMS
		rep.Targets = append(rep.Targets, dt)
	}
	return rep
}

func computeDeltaTarget(source, target string, b, h Point) DeltaTarget {
	b.ELFSections.ComputeTotals()
	h.ELFSections.ComputeTotals()

	dt := DeltaTarget{
		Source:               source,
		Target:               target,
		BaseCommitSHA:        b.CommitSHA,
		HeadCommitSHA:        h.CommitSHA,
		BaseTextBytes:        b.ELFSections.TextBytes,
		HeadTextBytes:        h.ELFSections.TextBytes,
		DeltaTextBytes:       h.ELFSections.TextBytes - b.ELFSections.TextBytes,
		BaseRodataBytes:      b.ELFSections.RodataBytes,
		HeadRodataBytes:      h.ELFSections.RodataBytes,
		DeltaRodataBytes:     h.ELFSections.RodataBytes - b.ELFSections.RodataBytes,
		BaseDataBytes:        b.ELFSections.DataBytes,
		HeadDataBytes:        h.ELFSections.DataBytes,
		DeltaDataBytes:       h.ELFSections.DataBytes - b.ELFSections.DataBytes,
		BaseBSSBytes:         b.ELFSections.BSSBytes,
		HeadBSSBytes:         h.ELFSections.BSSBytes,
		DeltaBSSBytes:        h.ELFSections.BSSBytes - b.ELFSections.BSSBytes,
		BaseFlashBytes:       b.ELFSections.FlashBytes,
		HeadFlashBytes:       h.ELFSections.FlashBytes,
		DeltaFlashBytes:      h.ELFSections.FlashBytes - b.ELFSections.FlashBytes,
		DeltaFlashPct:        round2(pctIncrease(float64(b.ELFSections.FlashBytes), float64(h.ELFSections.FlashBytes))),
		BaseRAMBytes:         b.ELFSections.RAMBytes,
		HeadRAMBytes:         h.ELFSections.RAMBytes,
		DeltaRAMBytes:        h.ELFSections.RAMBytes - b.ELFSections.RAMBytes,
		DeltaRAMPct:          round2(pctIncrease(float64(b.ELFSections.RAMBytes), float64(h.ELFSections.RAMBytes))),
		BaseTestDurationMS:   b.TestDurationMS,
		HeadTestDurationMS:   h.TestDurationMS,
		DeltaTestDurationMS:  h.TestDurationMS - b.TestDurationMS,
		DeltaTestDurationPct: round2(pctIncrease(float64(b.TestDurationMS), float64(h.TestDurationMS))),
		BaseEmulatorMIPS:     round2(b.EmulatorMIPS),
		HeadEmulatorMIPS:     round2(h.EmulatorMIPS),
		DeltaEmulatorMIPS:    round2(h.EmulatorMIPS - b.EmulatorMIPS),
		DeltaEmulatorMIPSPct: round2(pctIncrease(b.EmulatorMIPS, h.EmulatorMIPS)),
		BaseMCDCCoveragePct:  round2(b.MCDCCoveragePct),
		HeadMCDCCoveragePct:  round2(h.MCDCCoveragePct),
		DeltaMCDCCoveragePP:  round2(h.MCDCCoveragePct - b.MCDCCoveragePct),
	}

	if b.ELFSections.FlashBytes > 0 && h.ELFSections.FlashBytes > 0 && dt.DeltaFlashPct > sizeBloatAlertThresholdPct {
		dt.AlertReasons = append(dt.AlertReasons, fmt.Sprintf("flash +%.2f%% (>%.0f%%)", dt.DeltaFlashPct, sizeBloatAlertThresholdPct))
	}
	if b.ELFSections.RAMBytes > 0 && h.ELFSections.RAMBytes > 0 && dt.DeltaRAMPct > sizeBloatAlertThresholdPct {
		dt.AlertReasons = append(dt.AlertReasons, fmt.Sprintf("ram +%.2f%% (>%.0f%%)", dt.DeltaRAMPct, sizeBloatAlertThresholdPct))
	}
	if b.EmulatorMIPS > 0 && h.EmulatorMIPS > 0 && dt.DeltaEmulatorMIPSPct < -perfDropAlertThresholdPct {
		dt.AlertReasons = append(dt.AlertReasons, fmt.Sprintf("mips %.2f%% (<-%.0f%%)", dt.DeltaEmulatorMIPSPct, perfDropAlertThresholdPct))
	}
	if b.TestDurationMS > 0 && h.TestDurationMS > 0 && dt.DeltaTestDurationPct > perfDropAlertThresholdPct {
		dt.AlertReasons = append(dt.AlertReasons, fmt.Sprintf("duration +%.2f%% (>%.0f%%)", dt.DeltaTestDurationPct, perfDropAlertThresholdPct))
	}
	return dt
}

// RenderMarkdown formats the delta report as a deterministic Markdown PR comment.
func (r DeltaReport) RenderMarkdown() string {
	var b strings.Builder
	b.WriteString("## Telemetry Delta Report")
	if r.PRNumber > 0 {
		fmt.Fprintf(&b, " (PR #%d vs `%s`)", r.PRNumber, fallbackStr(r.BaseBranch, "dev"))
	} else {
		fmt.Fprintf(&b, " (vs `%s`)", fallbackStr(r.BaseBranch, "dev"))
	}
	b.WriteString("\n\n")
	if r.Repository != "" {
		fmt.Fprintf(&b, "- **Repository:** `%s`\n", r.Repository)
	}
	if r.BaseCommitSHA != "" || r.HeadCommitSHA != "" {
		fmt.Fprintf(&b, "- **Commits:** `%s` -> `%s`\n", shortSHA(r.BaseCommitSHA), shortSHA(r.HeadCommitSHA))
	}
	status := "PASS"
	if r.HasAlerts {
		status = "ALERT (regression threshold exceeded)"
	}
	fmt.Fprintf(&b, "- **Status:** %s\n", status)
	fmt.Fprintf(&b, "- **Net Totals:** Flash `%s B`, RAM `%s B`, Test Duration `%s ms`\n\n",
		signedInt(r.TotalFlashDelta), signedInt(r.TotalRAMDelta), signedInt(r.TotalDurDeltaMS))

	if len(r.Targets) == 0 {
		b.WriteString("_No matching telemetry targets to compare._\n")
		return b.String()
	}

	b.WriteString("| Source | Target | Flash (B) | RAM (B) | .text / .rodata / .data / .bss (B) | Duration (ms) | MIPS | MC/DC (%) | Status |\n")
	b.WriteString("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n")
	for _, t := range r.Targets {
		targetStatus := "OK"
		if len(t.AlertReasons) > 0 {
			targetStatus = "ALERT: " + strings.Join(t.AlertReasons, "; ")
		}
		fmt.Fprintf(&b,
			"| `%s` | `%s` | %d (%s, %s%%) | %d (%s, %s%%) | %s / %s / %s / %s | %d (%s, %s%%) | %.2f (%s) | %.2f (%s pp) | %s |\n",
			t.Source, t.Target,
			t.HeadFlashBytes, signedInt(t.DeltaFlashBytes), signedFloat(t.DeltaFlashPct),
			t.HeadRAMBytes, signedInt(t.DeltaRAMBytes), signedFloat(t.DeltaRAMPct),
			signedInt(t.DeltaTextBytes), signedInt(t.DeltaRodataBytes), signedInt(t.DeltaDataBytes), signedInt(t.DeltaBSSBytes),
			t.HeadTestDurationMS, signedInt(t.DeltaTestDurationMS), signedFloat(t.DeltaTestDurationPct),
			t.HeadEmulatorMIPS, signedFloat(t.DeltaEmulatorMIPS),
			t.HeadMCDCCoveragePct, signedFloat(t.DeltaMCDCCoveragePP),
			targetStatus,
		)
	}
	return b.String()
}

func fallbackStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	if sha == "" {
		return "--"
	}
	return sha
}

func signedInt(v int64) string {
	if v > 0 {
		return fmt.Sprintf("+%d", v)
	}
	return fmt.Sprintf("%d", v)
}

func signedFloat(v float64) string {
	v = round2(v)
	if v > 0 {
		return fmt.Sprintf("+%.2f", v)
	}
	return fmt.Sprintf("%.2f", v)
}
