// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Only explicitly allowlisted, non-secret fields are decoded from controller
// configuration files. Credentials, secret paths, tokens, and keys are ignored.
type rawControllerConfig struct {
	Provider            string            `json:"provider"`
	RuntimeDirectory    string            `json:"runtime_directory"`
	MaxRunners          int               `json:"max_runners"`
	MaxConcurrentVMs    int               `json:"max_concurrent_vms"`
	DailySpendCapUSD    float64           `json:"daily_spend_cap_usd"`
	MonthlySpendCapUSD  float64           `json:"monthly_spend_cap_usd"`
	FallbackConfigFile  string            `json:"fallback_config_file"`
	FallbackConfigFiles []string          `json:"fallback_config_files"`
	OverflowTiers       []rawOverflowTier `json:"overflow_tiers"`
	HILArtifactUpload   json.RawMessage   `json:"hil_artifact_upload"`
	Policy              rawPolicy         `json:"policy"`
	ProviderConfig      rawProviderConfig `json:"provider_config"`
}

type rawOverflowTier struct {
	ConfigFile       string `json:"config_file"`
	Priority         int    `json:"priority"`
	MaxConcurrentVMs int    `json:"max_concurrent_vms"`
}

type rawPolicy struct {
	Repository string   `json:"repository"`
	Labels     []string `json:"labels"`
}

type rawProviderConfig struct {
	GuestOS          string           `json:"guest_os"`
	PoolName         string           `json:"pool_name"`
	MaxConcurrentVMs int              `json:"max_concurrent_vms"`
	AllowedSlots     []string         `json:"allowed_slots"`
	AllowedVMIDs     []int            `json:"allowed_vmids"`
	Regions          []rawRegion      `json:"regions"`
	Budget           *rawBudgetConfig `json:"budget"`
	Hosts            []rawHyperVHost  `json:"hosts"`
}

type rawRegion struct {
	Location   string `json:"location"`
	MaxVCPUs   int    `json:"max_vcpus"`
	VCPUsPerVM int    `json:"vcpus_per_vm"`
}

type rawBudgetConfig struct {
	BudgetName         string  `json:"budget_name"`
	BudgetLimitUSD     float64 `json:"budget_limit_usd"`
	MaxSpendUSD        float64 `json:"max_spend_usd"`
	MaxBudgetPercent   float64 `json:"max_budget_percent"`
	DailySpendLimitUSD float64 `json:"daily_spend_limit_usd"`
	LocalLedgerFile    string  `json:"local_ledger_file"`
}

type rawHyperVHost struct {
	Name               string `json:"name"`
	Role               string `json:"role"`
	Transport          string `json:"transport"`
	SSHHost            string `json:"ssh_host"`
	SSHPort            int    `json:"ssh_port"`
	SSHUser            string `json:"ssh_user"`
	SSHIdentityFile    string `json:"ssh_identity_file"`
	SSHKnownHostsFile  string `json:"ssh_known_hosts_file"`
	VSwitch            string `json:"vswitch"`
	DrainCheckScript   string `json:"drain_check_script"`
	MaxVCPUs           int    `json:"max_vcpus"`
	MaxMemoryMB        int    `json:"max_memory_mb"`
	MaxConcurrentVMs   int    `json:"max_concurrent_vms"`
	AllowPrivilegedHIL bool   `json:"allow_privileged_hil"`
	Disabled           bool   `json:"disabled"`
}

type rawActiveVMUsage struct {
	HourlyRateUSD float64   `json:"hourly_rate_usd"`
	StartedAt     time.Time `json:"started_at"`
}

type rawAzureLedger struct {
	Date             string                      `json:"date"`
	DailyDate        string                      `json:"daily_date"`
	DailySpendUSD    float64                     `json:"daily_spend_usd"`
	DailySpendByDate map[string]float64          `json:"daily_spend_by_date"`
	PeriodSpendUSD   float64                     `json:"period_spend_usd"`
	TotalTrackedUSD  float64                     `json:"total_tracked_usd"`
	AzureReportedUSD float64                     `json:"azure_reported_usd"`
	ActiveVMs        map[string]rawActiveVMUsage `json:"active_vms"`
	LastUpdated      time.Time                   `json:"last_updated"`
}

type hostProbeTarget struct {
	Name               string
	Role               string
	Transport          string
	SSHHost            string
	SSHPort            int
	SSHUser            string
	SSHIdentityFile    string
	SSHKnownHostsFile  string
	VSwitch            string
	DrainCheckScript   string
	MaxVCPUs           int
	MaxMemoryMB        int
	MaxConcurrentVMs   int
	AllowPrivilegedHIL bool
	Disabled           bool
}

type discoveredController struct {
	Name       string
	Repository string
	GuestOS    string
	Tiers      []discoveredTier
}

type discoveredTier struct {
	ConfigPath       string
	Priority         int
	Role             string
	Provider         string
	MaxConcurrentVMs int
	ConfiguredSlots  int
	AllowsHIL        bool
	Regions          []string
	Budget           *BudgetView
	HostTargets      []hostProbeTarget
}

func discoverControllers(configDir string, now time.Time) []discoveredController {
	configDir = strings.TrimSpace(configDir)
	if configDir == "" {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(configDir, "controller-*.json"))
	if err != nil || len(matches) == 0 {
		return nil
	}
	sort.Strings(matches)

	byPath := make(map[string]rawControllerConfig, len(matches))
	referencedAsFallback := make(map[string]bool)
	for _, path := range matches {
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		var cfg rawControllerConfig
		if decErr := json.Unmarshal(raw, &cfg); decErr != nil || strings.TrimSpace(cfg.Provider) == "" {
			continue
		}
		clean := filepath.Clean(path)
		byPath[clean] = cfg
		for _, fb := range resolveRawTiers(cfg) {
			referencedAsFallback[filepath.Clean(fb.ConfigFile)] = true
		}
	}

	var roots []string
	for path := range byPath {
		if !referencedAsFallback[path] {
			roots = append(roots, path)
		}
	}
	sort.Strings(roots)

	out := make([]discoveredController, 0, len(roots))
	for _, rootPath := range roots {
		root := byPath[rootPath]
		ctrlName := deriveControllerName(rootPath, root)
		tiers := []discoveredTier{
			buildDiscoveredTier(rootPath, root, 0, "primary", 0, now),
		}
		for idx, fb := range resolveRawTiers(root) {
			fbPath := filepath.Clean(fb.ConfigFile)
			fbCfg, ok := byPath[fbPath]
			if !ok {
				if raw, err := os.ReadFile(fbPath); err == nil {
					_ = json.Unmarshal(raw, &fbCfg)
				}
			}
			if strings.TrimSpace(fbCfg.Provider) == "" {
				continue
			}
			prio := fb.Priority
			if prio <= 0 {
				prio = (idx + 1) * 10
			}
			tiers = append(tiers, buildDiscoveredTier(fbPath, fbCfg, prio, "overflow", fb.MaxConcurrentVMs, now))
		}
		guestOS := strings.TrimSpace(root.ProviderConfig.GuestOS)
		if guestOS == "" {
			guestOS = "linux"
		}
		out = append(out, discoveredController{
			Name:       ctrlName,
			Repository: strings.TrimSpace(root.Policy.Repository),
			GuestOS:    guestOS,
			Tiers:      tiers,
		})
	}
	return out
}

func resolveRawTiers(cfg rawControllerConfig) []rawOverflowTier {
	switch {
	case len(cfg.OverflowTiers) > 0:
		out := make([]rawOverflowTier, len(cfg.OverflowTiers))
		copy(out, cfg.OverflowTiers)
		hasPrio := false
		for _, t := range out {
			if t.Priority > 0 {
				hasPrio = true
				break
			}
		}
		if hasPrio {
			eff := func(p int) int {
				if p <= 0 {
					return math.MaxInt
				}
				return p
			}
			sort.SliceStable(out, func(i, j int) bool {
				return eff(out[i].Priority) < eff(out[j].Priority)
			})
		}
		return out
	case len(cfg.FallbackConfigFiles) > 0:
		out := make([]rawOverflowTier, 0, len(cfg.FallbackConfigFiles))
		for i, p := range cfg.FallbackConfigFiles {
			out = append(out, rawOverflowTier{ConfigFile: p, Priority: (i + 1) * 10})
		}
		return out
	case strings.TrimSpace(cfg.FallbackConfigFile) != "":
		return []rawOverflowTier{{ConfigFile: cfg.FallbackConfigFile, Priority: 10}}
	default:
		return nil
	}
}

func deriveControllerName(path string, cfg rawControllerConfig) string {
	base := strings.TrimSuffix(filepath.Base(path), ".json")
	base = strings.TrimPrefix(base, "controller-")
	provSuffix := "-" + strings.TrimSpace(cfg.Provider)
	if strings.HasSuffix(base, provSuffix) {
		base = strings.TrimSuffix(base, provSuffix)
	}
	if base != "" {
		return base
	}
	if cfg.Policy.Repository != "" {
		return cfg.Policy.Repository
	}
	return cfg.Provider
}

func buildDiscoveredTier(path string, cfg rawControllerConfig, priority int, role string, capOverride int, now time.Time) discoveredTier {
	slots := configuredSlotCount(cfg)
	maxConc := cfg.MaxConcurrentVMs
	if maxConc <= 0 {
		maxConc = cfg.ProviderConfig.MaxConcurrentVMs
	}
	if maxConc <= 0 {
		maxConc = cfg.MaxRunners
	}
	if maxConc <= 0 {
		maxConc = slots
	}
	if capOverride > 0 && (maxConc == 0 || capOverride < maxConc) {
		maxConc = capOverride
	}
	if slots > 0 && maxConc > slots {
		maxConc = slots
	}

	regions := make([]string, 0, len(cfg.ProviderConfig.Regions))
	for _, r := range cfg.ProviderConfig.Regions {
		if loc := strings.TrimSpace(r.Location); loc != "" {
			regions = append(regions, loc)
		}
	}

	hosts := make([]hostProbeTarget, 0, len(cfg.ProviderConfig.Hosts))
	for _, h := range cfg.ProviderConfig.Hosts {
		hosts = append(hosts, hostProbeTarget{
			Name:               strings.TrimSpace(h.Name),
			Role:               strings.TrimSpace(h.Role),
			Transport:          strings.TrimSpace(h.Transport),
			SSHHost:            strings.TrimSpace(h.SSHHost),
			SSHPort:            h.SSHPort,
			SSHUser:            strings.TrimSpace(h.SSHUser),
			SSHIdentityFile:    strings.TrimSpace(h.SSHIdentityFile),
			SSHKnownHostsFile:  strings.TrimSpace(h.SSHKnownHostsFile),
			VSwitch:            strings.TrimSpace(h.VSwitch),
			DrainCheckScript:   strings.TrimSpace(h.DrainCheckScript),
			MaxVCPUs:           h.MaxVCPUs,
			MaxMemoryMB:        h.MaxMemoryMB,
			MaxConcurrentVMs:   h.MaxConcurrentVMs,
			AllowPrivilegedHIL: h.AllowPrivilegedHIL,
			Disabled:           h.Disabled,
		})
	}

	return discoveredTier{
		ConfigPath:       path,
		Priority:         priority,
		Role:             role,
		Provider:         strings.TrimSpace(cfg.Provider),
		MaxConcurrentVMs: maxConc,
		ConfiguredSlots:  slots,
		AllowsHIL:        len(cfg.HILArtifactUpload) > 0 && string(cfg.HILArtifactUpload) != "null",
		Regions:          regions,
		Budget:           loadSanitizedBudget(cfg, now),
		HostTargets:      hosts,
	}
}

func configuredSlotCount(cfg rawControllerConfig) int {
	if n := len(cfg.ProviderConfig.AllowedSlots); n > 0 {
		return n
	}
	if n := len(cfg.ProviderConfig.AllowedVMIDs); n > 0 {
		return n
	}
	if len(cfg.ProviderConfig.Regions) > 0 {
		total := 0
		for _, r := range cfg.ProviderConfig.Regions {
			if r.MaxVCPUs > 0 && r.VCPUsPerVM > 0 {
				total += r.MaxVCPUs / r.VCPUsPerVM
			}
		}
		if total > 0 {
			return total
		}
	}
	if len(cfg.ProviderConfig.Hosts) > 0 {
		total := 0
		for _, h := range cfg.ProviderConfig.Hosts {
			if !h.Disabled && h.MaxConcurrentVMs > 0 {
				total += h.MaxConcurrentVMs
			}
		}
		if total > 0 {
			return total
		}
	}
	if cfg.MaxConcurrentVMs > 0 {
		return cfg.MaxConcurrentVMs
	}
	return cfg.MaxRunners
}

func loadSanitizedBudget(cfg rawControllerConfig, now time.Time) *BudgetView {
	b := cfg.ProviderConfig.Budget
	if b == nil && cfg.DailySpendCapUSD <= 0 && cfg.MonthlySpendCapUSD <= 0 {
		return nil
	}
	view := &BudgetView{}
	if b != nil {
		view.BudgetName = strings.TrimSpace(b.BudgetName)
		view.BudgetLimitUSD = b.BudgetLimitUSD
		view.MaxSpendUSD = b.MaxSpendUSD
		view.DailyLimitUSD = b.DailySpendLimitUSD
		if ledgerPath := strings.TrimSpace(b.LocalLedgerFile); ledgerPath != "" {
			if raw, err := os.ReadFile(ledgerPath); err == nil {
				var ledger rawAzureLedger
				if json.Unmarshal(raw, &ledger) == nil {
					today := now.UTC().Format("2006-01-02")
					dayStart := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
					accruedTotal := 0.0
					accruedToday := 0.0
					for _, vm := range ledger.ActiveVMs {
						if vm.HourlyRateUSD <= 0 || vm.StartedAt.IsZero() || !now.UTC().After(vm.StartedAt) {
							continue
						}
						accruedTotal += now.UTC().Sub(vm.StartedAt).Hours() * vm.HourlyRateUSD
						startToday := vm.StartedAt
						if startToday.Before(dayStart) {
							startToday = dayStart
						}
						if now.UTC().After(startToday) {
							accruedToday += now.UTC().Sub(startToday).Hours() * vm.HourlyRateUSD
						}
					}
					if v, ok := ledger.DailySpendByDate[today]; ok {
						view.DailySpendUSD = v + accruedToday
					} else if ledger.DailyDate == today || ledger.Date == today {
						view.DailySpendUSD = ledger.DailySpendUSD + accruedToday
					} else if accruedToday > 0 {
						view.DailySpendUSD = accruedToday
					}
					tracked := ledger.PeriodSpendUSD
					if ledger.TotalTrackedUSD > tracked {
						tracked = ledger.TotalTrackedUSD
					}
					tracked += accruedTotal
					eff := ledger.AzureReportedUSD
					if tracked > eff {
						eff = tracked
					}
					view.DailySpendUSD = math.Round(view.DailySpendUSD*100) / 100
					view.EffectiveSpendUSD = math.Round(eff*100) / 100
					view.UpdatedAt = ledger.LastUpdated
				}
			}
		}
	}
	if view.DailyLimitUSD <= 0 && cfg.DailySpendCapUSD > 0 {
		view.DailyLimitUSD = cfg.DailySpendCapUSD
	}
	if view.BudgetLimitUSD <= 0 && cfg.MonthlySpendCapUSD > 0 {
		view.BudgetLimitUSD = cfg.MonthlySpendCapUSD
	}
	if view.BudgetLimitUSD > 0 && view.EffectiveSpendUSD > 0 {
		view.PercentUsed = math.Round((view.EffectiveSpendUSD/view.BudgetLimitUSD)*1000) / 10
	}
	if (view.DailyLimitUSD > 0 && view.DailySpendUSD >= view.DailyLimitUSD) ||
		(view.MaxSpendUSD > 0 && view.EffectiveSpendUSD >= view.MaxSpendUSD) ||
		(view.BudgetLimitUSD > 0 && view.EffectiveSpendUSD >= view.BudgetLimitUSD) {
		view.LimitReached = true
	}
	return view
}
