// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package telemetry defines standardized firmware/emulator metrics schemas,
// ELF section inspection, regression threshold evaluation, and deterministic
// PR-vs-dev delta reporting.
package telemetry

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// SchemaVersion is the current standardized telemetry JSON schema version.
	SchemaVersion = 1

	// SizeBloatAlertThresholdPct triggers an alert when flash or RAM grows by >5%.
	sizeBloatAlertThresholdPct = 5.0
	// PerfDropAlertThresholdPct triggers an alert when MIPS drops >10% or test duration increases >10%.
	perfDropAlertThresholdPct = 10.0

	SourceFirmware = "ra8-firmware"
	sourceEmulator = "ra8-emulator"
	sourceCI       = "ra8-ci"
)

var (
	commitSHAPattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Pattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	providerPattern   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// ELFSections captures flash/RAM section sizes from an ELF binary.
type ELFSections struct {
	TextBytes   int64 `json:"text_bytes"`
	RodataBytes int64 `json:"rodata_bytes"`
	DataBytes   int64 `json:"data_bytes"`
	BSSBytes    int64 `json:"bss_bytes"`
	FlashBytes  int64 `json:"flash_bytes"`
	RAMBytes    int64 `json:"ram_bytes"`
}

// ComputeTotals populates FlashBytes and RAMBytes from section byte counts.
func (s *ELFSections) ComputeTotals() {
	s.FlashBytes = s.TextBytes + s.RodataBytes + s.DataBytes
	s.RAMBytes = s.DataBytes + s.BSSBytes
}

// Validate ensures all section sizes are non-negative and totals agree.
func (s ELFSections) Validate() error {
	if s.TextBytes < 0 || s.RodataBytes < 0 || s.DataBytes < 0 || s.BSSBytes < 0 {
		return fmt.Errorf("elf section byte counts must be non-negative")
	}
	wantFlash := s.TextBytes + s.RodataBytes + s.DataBytes
	wantRAM := s.DataBytes + s.BSSBytes
	if s.FlashBytes != 0 && s.FlashBytes != wantFlash {
		return fmt.Errorf("flash_bytes %d does not match text+rodata+data %d", s.FlashBytes, wantFlash)
	}
	if s.RAMBytes != 0 && s.RAMBytes != wantRAM {
		return fmt.Errorf("ram_bytes %d does not match data+bss %d", s.RAMBytes, wantRAM)
	}
	return nil
}

// Sample represents one commit/target telemetry observation.
type Sample struct {
	Source          string         `json:"source"`
	Target          string         `json:"target"`
	ELFPath         string         `json:"elf_path,omitempty"`
	ELFSHA256       string         `json:"elf_sha256,omitempty"`
	ELFSections     ELFSections    `json:"elf_sections"`
	TestDurationMS  int64          `json:"test_duration_ms"`
	EmulatorMIPS    float64        `json:"emulator_mips"`
	MCDCCoveragePct float64        `json:"mcdc_coverage_pct"`
	Provider        string         `json:"provider,omitempty"`
	CloudCostUSD    float64        `json:"cloud_cost_usd,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

// Validate checks sample invariants.
func (s *Sample) Validate() error {
	switch s.Source {
	case SourceFirmware, sourceEmulator, sourceCI:
	default:
		return fmt.Errorf("unsupported telemetry source %q", s.Source)
	}
	s.Target = strings.TrimSpace(s.Target)
	if s.Target == "" || len(s.Target) > 128 {
		return fmt.Errorf("target must be 1..128 bytes")
	}
	if len(s.ELFPath) > 512 {
		return fmt.Errorf("elf_path exceeds 512 bytes")
	}
	if s.ELFSHA256 != "" && !sha256Pattern.MatchString(s.ELFSHA256) {
		return fmt.Errorf("elf_sha256 must be 64 lowercase hex characters")
	}
	if err := s.ELFSections.Validate(); err != nil {
		return err
	}
	s.ELFSections.ComputeTotals()
	if s.TestDurationMS < 0 {
		return fmt.Errorf("test_duration_ms must be non-negative")
	}
	if math.IsNaN(s.EmulatorMIPS) || math.IsInf(s.EmulatorMIPS, 0) || s.EmulatorMIPS < 0 {
		return fmt.Errorf("emulator_mips must be finite and non-negative")
	}
	if math.IsNaN(s.MCDCCoveragePct) || math.IsInf(s.MCDCCoveragePct, 0) || s.MCDCCoveragePct < 0 || s.MCDCCoveragePct > 100 {
		return fmt.Errorf("mcdc_coverage_pct must be in [0, 100]")
	}
	if s.Provider != "" && !providerPattern.MatchString(s.Provider) {
		return fmt.Errorf("invalid provider %q", s.Provider)
	}
	if math.IsNaN(s.CloudCostUSD) || math.IsInf(s.CloudCostUSD, 0) || s.CloudCostUSD < 0 {
		return fmt.Errorf("cloud_cost_usd must be finite and non-negative")
	}
	return nil
}

// PRCostSample captures per-PR cloud provider utilization and spend.
type PRCostSample struct {
	Provider        string  `json:"provider"`
	Tier            int     `json:"tier,omitempty"`
	VMRuns          int     `json:"vm_runs"`
	DurationSeconds int64   `json:"duration_seconds"`
	CostUSD         float64 `json:"cost_usd"`
}

// Validate checks PR cost sample invariants and fills default tier when omitted.
func (c *PRCostSample) Validate() error {
	if !providerPattern.MatchString(c.Provider) {
		return fmt.Errorf("invalid cost provider %q", c.Provider)
	}
	if c.Tier == 0 {
		c.Tier = ProviderTier(c.Provider)
	}
	if c.Tier < 1 || c.Tier > 4 {
		return fmt.Errorf("tier must be in [1, 4]")
	}
	if c.VMRuns < 0 {
		return fmt.Errorf("vm_runs must be non-negative")
	}
	if c.DurationSeconds < 0 {
		return fmt.Errorf("duration_seconds must be non-negative")
	}
	if math.IsNaN(c.CostUSD) || math.IsInf(c.CostUSD, 0) || c.CostUSD < 0 {
		return fmt.Errorf("cost_usd must be finite and non-negative")
	}
	return nil
}

// ProviderTier maps known 4-tier infrastructure providers to tiers 1..4.
func ProviderTier(provider string) int {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "azure":
		return 1
	case "gcp":
		return 2
	case "proxmox":
		return 3
	case "hyperv":
		return 4
	default:
		return 4
	}
}

// IngestRequest is the canonical JSON payload accepted by POST /v1/telemetry/ingest
// and produced by `ra8-ci telemetry emit`.
type IngestRequest struct {
	SchemaVersion   int            `json:"schema_version"`
	Repository      string         `json:"repository"`
	Branch          string         `json:"branch"`
	CommitSHA       string         `json:"commit_sha"`
	PRNumber        int            `json:"pr_number,omitempty"`
	WorkflowRunID   int64          `json:"workflow_run_id,omitempty"`
	CommitTimestamp time.Time      `json:"commit_timestamp,omitempty"`
	Samples         []Sample       `json:"samples"`
	PRCosts         []PRCostSample `json:"pr_costs,omitempty"`
}

// Validate verifies the entire ingestion payload.
func (r *IngestRequest) Validate() error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %d", r.SchemaVersion)
	}
	if !repositoryPattern.MatchString(r.Repository) || len(r.Repository) > 512 {
		return fmt.Errorf("repository must be owner/name")
	}
	if len(r.Branch) > 255 {
		return fmt.Errorf("branch exceeds 255 bytes")
	}
	if !commitSHAPattern.MatchString(r.CommitSHA) {
		return fmt.Errorf("commit_sha must be 40 lowercase hex characters")
	}
	if r.PRNumber < 0 {
		return fmt.Errorf("pr_number must be non-negative")
	}
	if r.WorkflowRunID < 0 {
		return fmt.Errorf("workflow_run_id must be non-negative")
	}
	if len(r.Samples) == 0 && len(r.PRCosts) == 0 {
		return fmt.Errorf("at least one telemetry sample or pr_cost entry is required")
	}
	if len(r.Samples) > 256 || len(r.PRCosts) > 64 {
		return fmt.Errorf("telemetry batch exceeds limit")
	}
	for i := range r.Samples {
		if err := r.Samples[i].Validate(); err != nil {
			return fmt.Errorf("samples[%d]: %w", i, err)
		}
	}
	for i := range r.PRCosts {
		if err := r.PRCosts[i].Validate(); err != nil {
			return fmt.Errorf("pr_costs[%d]: %w", i, err)
		}
	}
	return nil
}

// Point represents a stored historical commit telemetry data point.
type Point struct {
	ID              string      `json:"id"`
	Repository      string      `json:"repository"`
	Branch          string      `json:"branch"`
	CommitSHA       string      `json:"commit_sha"`
	PRNumber        int         `json:"pr_number,omitempty"`
	WorkflowRunID   int64       `json:"workflow_run_id,omitempty"`
	Source          string      `json:"source"`
	Target          string      `json:"target"`
	ELFPath         string      `json:"elf_path,omitempty"`
	ELFSHA256       string      `json:"elf_sha256,omitempty"`
	ELFSections     ELFSections `json:"elf_sections"`
	TestDurationMS  int64       `json:"test_duration_ms"`
	EmulatorMIPS    float64     `json:"emulator_mips"`
	MCDCCoveragePct float64     `json:"mcdc_coverage_pct"`
	CloudCostUSD    float64     `json:"cloud_cost_usd,omitempty"`
	Provider        string      `json:"provider,omitempty"`
	CommitTimestamp time.Time   `json:"commit_timestamp"`
	RecordedAt      time.Time   `json:"recorded_at"`
}

// RegressionAlert describes a >5% size bloat or >10% performance drop.
type RegressionAlert struct {
	Repository   string  `json:"repository"`
	Source       string  `json:"source"`
	Target       string  `json:"target"`
	Metric       string  `json:"metric"`
	Severity     string  `json:"severity"`
	CommitSHA    string  `json:"commit_sha"`
	BaselineSHA  string  `json:"baseline_sha"`
	BaselineVal  float64 `json:"baseline_value"`
	CurrentVal   float64 `json:"current_value"`
	ChangePct    float64 `json:"change_pct"`
	ThresholdPct float64 `json:"threshold_pct"`
	Message      string  `json:"message"`
}

// EvaluateRegressions compares the latest observation for each (repository, source, target)
// against its baseline observation (immediately preceding commit on the default/baseline series)
// and emits alerts for >5% flash/RAM bloat or >10% MIPS/test-duration regression.
func EvaluateRegressions(points []Point) []RegressionAlert {
	type key struct{ repo, source, target string }
	grouped := make(map[key][]Point)
	for _, p := range points {
		k := key{p.Repository, p.Source, p.Target}
		grouped[k] = append(grouped[k], p)
	}
	keys := make([]key, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].repo != keys[j].repo {
			return keys[i].repo < keys[j].repo
		}
		if keys[i].source != keys[j].source {
			return keys[i].source < keys[j].source
		}
		return keys[i].target < keys[j].target
	})

	var alerts []RegressionAlert
	for _, k := range keys {
		series := grouped[k]
		if len(series) < 2 {
			continue
		}
		sort.SliceStable(series, func(i, j int) bool {
			if !series[i].CommitTimestamp.Equal(series[j].CommitTimestamp) {
				return series[i].CommitTimestamp.Before(series[j].CommitTimestamp)
			}
			return series[i].RecordedAt.Before(series[j].RecordedAt)
		})
		base := series[len(series)-2]
		curr := series[len(series)-1]
		alerts = append(alerts, comparePointsForAlerts(base, curr)...)
	}
	return alerts
}

func comparePointsForAlerts(base, curr Point) []RegressionAlert {
	var out []RegressionAlert
	if base.ELFSections.FlashBytes > 0 && curr.ELFSections.FlashBytes > 0 {
		pct := pctIncrease(float64(base.ELFSections.FlashBytes), float64(curr.ELFSections.FlashBytes))
		if pct > sizeBloatAlertThresholdPct {
			out = append(out, RegressionAlert{
				Repository: curr.Repository, Source: curr.Source, Target: curr.Target,
				Metric: "flash_bytes", Severity: "warning",
				CommitSHA: curr.CommitSHA, BaselineSHA: base.CommitSHA,
				BaselineVal: float64(base.ELFSections.FlashBytes), CurrentVal: float64(curr.ELFSections.FlashBytes),
				ChangePct: round2(pct), ThresholdPct: sizeBloatAlertThresholdPct,
				Message: fmt.Sprintf("%s flash grew +%.2f%% (%d -> %d B, >%.0f%% threshold)",
					curr.Target, pct, base.ELFSections.FlashBytes, curr.ELFSections.FlashBytes, sizeBloatAlertThresholdPct),
			})
		}
	}
	if base.ELFSections.RAMBytes > 0 && curr.ELFSections.RAMBytes > 0 {
		pct := pctIncrease(float64(base.ELFSections.RAMBytes), float64(curr.ELFSections.RAMBytes))
		if pct > sizeBloatAlertThresholdPct {
			out = append(out, RegressionAlert{
				Repository: curr.Repository, Source: curr.Source, Target: curr.Target,
				Metric: "ram_bytes", Severity: "warning",
				CommitSHA: curr.CommitSHA, BaselineSHA: base.CommitSHA,
				BaselineVal: float64(base.ELFSections.RAMBytes), CurrentVal: float64(curr.ELFSections.RAMBytes),
				ChangePct: round2(pct), ThresholdPct: sizeBloatAlertThresholdPct,
				Message: fmt.Sprintf("%s RAM grew +%.2f%% (%d -> %d B, >%.0f%% threshold)",
					curr.Target, pct, base.ELFSections.RAMBytes, curr.ELFSections.RAMBytes, sizeBloatAlertThresholdPct),
			})
		}
	}
	if base.EmulatorMIPS > 0 && curr.EmulatorMIPS > 0 {
		dropPct := pctDecrease(base.EmulatorMIPS, curr.EmulatorMIPS)
		if dropPct > perfDropAlertThresholdPct {
			out = append(out, RegressionAlert{
				Repository: curr.Repository, Source: curr.Source, Target: curr.Target,
				Metric: "emulator_mips", Severity: "danger",
				CommitSHA: curr.CommitSHA, BaselineSHA: base.CommitSHA,
				BaselineVal: base.EmulatorMIPS, CurrentVal: curr.EmulatorMIPS,
				ChangePct: round2(-dropPct), ThresholdPct: perfDropAlertThresholdPct,
				Message: fmt.Sprintf("%s emulator MIPS dropped -%.2f%% (%.2f -> %.2f MIPS, >%.0f%% threshold)",
					curr.Target, dropPct, base.EmulatorMIPS, curr.EmulatorMIPS, perfDropAlertThresholdPct),
			})
		}
	}
	if base.TestDurationMS > 0 && curr.TestDurationMS > 0 {
		slowPct := pctIncrease(float64(base.TestDurationMS), float64(curr.TestDurationMS))
		if slowPct > perfDropAlertThresholdPct {
			out = append(out, RegressionAlert{
				Repository: curr.Repository, Source: curr.Source, Target: curr.Target,
				Metric: "test_duration_ms", Severity: "warning",
				CommitSHA: curr.CommitSHA, BaselineSHA: base.CommitSHA,
				BaselineVal: float64(base.TestDurationMS), CurrentVal: float64(curr.TestDurationMS),
				ChangePct: round2(slowPct), ThresholdPct: perfDropAlertThresholdPct,
				Message: fmt.Sprintf("%s test duration slowed +%.2f%% (%d -> %d ms, >%.0f%% threshold)",
					curr.Target, slowPct, base.TestDurationMS, curr.TestDurationMS, perfDropAlertThresholdPct),
			})
		}
	}
	return out
}

func pctIncrease(base, curr float64) float64 {
	if base <= 0 {
		return 0
	}
	return ((curr - base) / base) * 100.0
}

func pctDecrease(base, curr float64) float64 {
	if base <= 0 {
		return 0
	}
	return ((base - curr) / base) * 100.0
}

func round2(v float64) float64 {
	r := math.Round(v*100) / 100
	if r == 0 {
		return 0
	}
	return r
}
