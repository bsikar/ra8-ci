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

	"github.com/bsikar/ra8-ci/engine/internal/store"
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
	ProviderTiers       []rawOverflowTier `json:"provider_tiers"`
	HILArtifactUpload   json.RawMessage   `json:"hil_artifact_upload"`
	Policy              rawPolicy         `json:"policy"`
	ProviderConfig      json.RawMessage   `json:"provider_config"`
}

type rawOverflowTier struct {
	ConfigFile        string          `json:"config_file"`
	Priority          int             `json:"priority"`
	MaxConcurrentVMs  int             `json:"max_concurrent_vms"`
	Provider          string          `json:"provider"`
	MaxRunners        int             `json:"max_runners"`
	Region            string          `json:"region"`
	Zones             []string        `json:"zones"`
	ProjectLabel      string          `json:"project_label"`
	ProjectID         string          `json:"project_id"`
	MachineType       string          `json:"machine_type"`
	ProvisioningModel string          `json:"provisioning_model"`
	Policy            rawPolicy       `json:"policy"`
	ProviderConfig    json.RawMessage `json:"provider_config"`
}

type rawPolicy struct {
	Repository string   `json:"repository"`
	Labels     []string `json:"labels"`
}

type rawKillSwitchConfig struct {
	Enabled        *bool   `json:"enabled"`
	BillingEnabled *bool   `json:"billing_enabled"`
	Triggered      bool    `json:"triggered"`
	State          string  `json:"state"`
	ThresholdUSD   float64 `json:"threshold_usd"`
}

type rawProviderConfig struct {
	GuestOS           string               `json:"guest_os"`
	PoolName          string               `json:"pool_name"`
	MaxConcurrentVMs  int                  `json:"max_concurrent_vms"`
	AllowedSlots      []string             `json:"allowed_slots"`
	AllowedVMIDs      []int                `json:"allowed_vmids"`
	Region            string               `json:"region"`
	Regions           []rawRegion          `json:"regions"`
	Zones             []string             `json:"zones"`
	ProjectLabel      string               `json:"project_label"`
	ProjectID         string               `json:"project_id"`
	MachineType       string               `json:"machine_type"`
	ProvisioningModel string               `json:"provisioning_model"`
	BillingEnabled    *bool                `json:"billing_enabled"`
	KillSwitch        *rawKillSwitchConfig `json:"kill_switch"`
	KillSwitchAlt     *rawKillSwitchConfig `json:"killswitch"`
	Budget            *rawBudgetConfig     `json:"budget"`
	Hosts             []rawHyperVHost      `json:"hosts"`
}

type rawRegion struct {
	Location   string `json:"location"`
	Region     string `json:"region"`
	MaxVCPUs   int    `json:"max_vcpus"`
	VCPUsPerVM int    `json:"vcpus_per_vm"`
}

func (r *rawRegion) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		r.Location = strings.TrimSpace(s)
		return nil
	}
	type alias rawRegion
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*r = rawRegion(a)
	if strings.TrimSpace(r.Location) == "" && strings.TrimSpace(r.Region) != "" {
		r.Location = strings.TrimSpace(r.Region)
	}
	return nil
}

type rawBudgetConfig struct {
	BudgetName             string  `json:"budget_name"`
	BudgetLimitUSD         float64 `json:"budget_limit_usd"`
	MaxSpendUSD            float64 `json:"max_spend_usd"`
	MaxBudgetPercent       float64 `json:"max_budget_percent"`
	DailySpendLimitUSD     float64 `json:"daily_spend_limit_usd"`
	PollIntervalSeconds    int     `json:"poll_interval_seconds"`
	LocalLedgerFile        string  `json:"local_ledger_file"`
	BillingEnabled         *bool   `json:"billing_enabled"`
	RequireBillingEnabled  *bool   `json:"require_billing_enabled"`
	KillSwitchEnabled      *bool   `json:"kill_switch_enabled"`
	KillswitchEnabled      *bool   `json:"killswitch_enabled"`
	KillSwitchState        string  `json:"kill_switch_state"`
	NetSpendLimitUSD       float64 `json:"net_spend_limit_usd"`
	KillSwitchThresholdUSD float64 `json:"kill_switch_threshold_usd"`
	CreditsOnly            bool    `json:"credits_only"`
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

type rawSpendLedger struct {
	Date                string                      `json:"date"`
	DailyDate           string                      `json:"daily_date"`
	DailySpendUSD       float64                     `json:"daily_spend_usd"`
	DailySpendByDate    map[string]float64          `json:"daily_spend_by_date"`
	PeriodSpendUSD      float64                     `json:"period_spend_usd"`
	TotalTrackedUSD     float64                     `json:"total_tracked_usd"`
	AzureReportedUSD    float64                     `json:"azure_reported_usd"`
	GCPReportedUSD      float64                     `json:"gcp_reported_usd"`
	ReportedUSD         float64                     `json:"reported_usd"`
	BillingEnabled      *bool                       `json:"billing_enabled"`
	KillSwitchTriggered bool                        `json:"kill_switch_triggered"`
	KillswitchTriggered bool                        `json:"killswitch_triggered"`
	KillSwitchState     string                      `json:"kill_switch_state"`
	ActiveVMs           map[string]rawActiveVMUsage `json:"active_vms"`
	LastPollAt          time.Time                   `json:"last_poll_at"`
	LastUpdated         time.Time                   `json:"last_updated"`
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
	ConfigPath        string
	Priority          int
	Role              string
	Provider          string
	MaxConcurrentVMs  int
	ConfiguredSlots   int
	AllowsHIL         bool
	ProjectLabel      string
	Regions           []string
	MachineType       string
	ProvisioningModel string
	Budget            *BudgetView
	KillSwitch        *KillSwitchView
	HostTargets       []hostProbeTarget
}

func parseRawProviderConfig(raw json.RawMessage) rawProviderConfig {
	var pc rawProviderConfig
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return pc
	}
	if json.Unmarshal(raw, &pc) == nil {
		return pc
	}
	// Fallback field-by-field decoding so an unexpected field shape on one
	// optional provider key never breaks loading the rest of the controller.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return pc
	}
	unmarshalField := func(key string, dst any) {
		if v, ok := fields[key]; ok {
			_ = json.Unmarshal(v, dst)
		}
	}
	unmarshalField("guest_os", &pc.GuestOS)
	unmarshalField("pool_name", &pc.PoolName)
	unmarshalField("max_concurrent_vms", &pc.MaxConcurrentVMs)
	unmarshalField("allowed_slots", &pc.AllowedSlots)
	unmarshalField("allowed_vmids", &pc.AllowedVMIDs)
	unmarshalField("region", &pc.Region)
	unmarshalField("regions", &pc.Regions)
	unmarshalField("zones", &pc.Zones)
	unmarshalField("project_label", &pc.ProjectLabel)
	unmarshalField("project_id", &pc.ProjectID)
	unmarshalField("machine_type", &pc.MachineType)
	unmarshalField("provisioning_model", &pc.ProvisioningModel)
	unmarshalField("billing_enabled", &pc.BillingEnabled)
	unmarshalField("kill_switch", &pc.KillSwitch)
	unmarshalField("killswitch", &pc.KillSwitchAlt)
	unmarshalField("budget", &pc.Budget)
	unmarshalField("hosts", &pc.Hosts)
	return pc
}

func resolveTierConfigPath(rootPath, configFile string) string {
	trimmed := strings.TrimSpace(configFile)
	if trimmed == "" {
		return ""
	}
	if filepath.IsAbs(trimmed) {
		return filepath.Clean(trimmed)
	}
	return filepath.Clean(filepath.Join(filepath.Dir(rootPath), trimmed))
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
			if fbPath := resolveTierConfigPath(clean, fb.ConfigFile); fbPath != "" && fbPath != clean {
				referencedAsFallback[fbPath] = true
			}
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
		rootPC := parseRawProviderConfig(root.ProviderConfig)
		ctrlName := deriveControllerName(rootPath, root)
		tiers := []discoveredTier{
			buildDiscoveredTier(rootPath, root, 0, "primary", 0, now),
		}
		for idx, fb := range resolveRawTiers(root) {
			prio := fb.Priority
			if prio <= 0 {
				prio = (idx + 1) * 10
			}
			fbPath := resolveTierConfigPath(rootPath, fb.ConfigFile)
			if fbPath == rootPath {
				continue
			}
			if fbPath != "" {
				fbCfg, ok := byPath[fbPath]
				if !ok {
					if raw, readErr := os.ReadFile(fbPath); readErr == nil {
						_ = json.Unmarshal(raw, &fbCfg)
					}
				}
				if strings.TrimSpace(fbCfg.Provider) == "" {
					continue
				}
				tiers = append(tiers, buildDiscoveredTier(fbPath, fbCfg, prio, "overflow", fb.MaxConcurrentVMs, now))
				continue
			}
			if inlineProv := strings.TrimSpace(fb.Provider); inlineProv != "" {
				inlineCfg := buildInlineTierConfig(fb)
				tiers = append(tiers, buildDiscoveredTier(rootPath, inlineCfg, prio, "overflow", fb.MaxConcurrentVMs, now))
			}
		}
		guestOS := strings.TrimSpace(rootPC.GuestOS)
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

func buildInlineTierConfig(fb rawOverflowTier) rawControllerConfig {
	pcRaw := fb.ProviderConfig
	if len(strings.TrimSpace(string(pcRaw))) == 0 || strings.TrimSpace(string(pcRaw)) == "null" {
		inlinePC := rawProviderConfig{
			Region:            fb.Region,
			Zones:             fb.Zones,
			ProjectLabel:      fb.ProjectLabel,
			ProjectID:         fb.ProjectID,
			MachineType:       fb.MachineType,
			ProvisioningModel: fb.ProvisioningModel,
			MaxConcurrentVMs:  fb.MaxConcurrentVMs,
		}
		if encoded, err := json.Marshal(inlinePC); err == nil {
			pcRaw = encoded
		}
	}
	return rawControllerConfig{
		Provider:         fb.Provider,
		MaxConcurrentVMs: fb.MaxConcurrentVMs,
		MaxRunners:       fb.MaxRunners,
		Policy:           fb.Policy,
		ProviderConfig:   pcRaw,
	}
}

func resolveRawTiers(cfg rawControllerConfig) []rawOverflowTier {
	switch {
	case len(cfg.OverflowTiers) > 0:
		return sortRawTiers(cfg.OverflowTiers)
	case len(cfg.ProviderTiers) > 0:
		return sortRawTiers(cfg.ProviderTiers)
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

func sortRawTiers(src []rawOverflowTier) []rawOverflowTier {
	out := make([]rawOverflowTier, len(src))
	copy(out, src)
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
	pc := parseRawProviderConfig(cfg.ProviderConfig)
	slots := configuredSlotCount(cfg, pc)
	maxConc := cfg.MaxConcurrentVMs
	if maxConc <= 0 {
		maxConc = pc.MaxConcurrentVMs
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

	prov := strings.TrimSpace(cfg.Provider)
	regions := collectTierRegions(pc)
	if strings.EqualFold(prov, "gcp") && len(regions) == 0 {
		regions = []string{"us-central1"}
	}
	provModel := strings.ToUpper(strings.TrimSpace(pc.ProvisioningModel))
	if strings.EqualFold(prov, "gcp") && provModel == "" {
		provModel = "SPOT"
	}
	hosts := make([]hostProbeTarget, 0, len(pc.Hosts))
	for _, h := range pc.Hosts {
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

	budget, killSwitch := loadSanitizedBudgetAndKillSwitch(path, cfg, pc, now)

	return discoveredTier{
		ConfigPath:        path,
		Priority:          priority,
		Role:              role,
		Provider:          prov,
		MaxConcurrentVMs:  maxConc,
		ConfiguredSlots:   slots,
		AllowsHIL:         !store.IsCloudProvider(prov) && len(cfg.HILArtifactUpload) > 0 && string(cfg.HILArtifactUpload) != "null",
		ProjectLabel:      sanitizeProjectLabel(pc.ProjectLabel, pc.ProjectID),
		Regions:           regions,
		MachineType:       strings.TrimSpace(pc.MachineType),
		ProvisioningModel: provModel,
		Budget:            budget,
		KillSwitch:        killSwitch,
		HostTargets:       hosts,
	}
}

func collectTierRegions(pc rawProviderConfig) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(r string) {
		r = strings.TrimSpace(r)
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	for _, r := range pc.Regions {
		add(r.Location)
	}
	add(pc.Region)
	if len(out) == 0 {
		for _, z := range pc.Zones {
			add(regionFromZone(z))
		}
	}
	return out
}

func regionFromZone(zone string) string {
	z := strings.TrimSpace(zone)
	if z == "" {
		return ""
	}
	parts := strings.Split(z, "-")
	if len(parts) >= 3 && len(parts[len(parts)-1]) <= 2 {
		return strings.Join(parts[:len(parts)-1], "-")
	}
	return z
}

func sanitizeProjectLabel(label, projectID string) string {
	if s := strings.TrimSpace(label); s != "" {
		return s
	}
	s := strings.TrimSpace(projectID)
	if s == "" || strings.Contains(s, "@") {
		return ""
	}
	s = strings.TrimPrefix(s, "projects/")
	if idx := strings.Index(s, "/"); idx > 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func configuredSlotCount(cfg rawControllerConfig, pc rawProviderConfig) int {
	if n := len(pc.AllowedSlots); n > 0 {
		return n
	}
	if n := len(pc.AllowedVMIDs); n > 0 {
		return n
	}
	if len(pc.Regions) > 0 {
		total := 0
		for _, r := range pc.Regions {
			if r.MaxVCPUs > 0 && r.VCPUsPerVM > 0 {
				total += r.MaxVCPUs / r.VCPUsPerVM
			}
		}
		if total > 0 {
			return total
		}
	}
	if len(pc.Hosts) > 0 {
		total := 0
		for _, h := range pc.Hosts {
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
	if pc.MaxConcurrentVMs > 0 {
		return pc.MaxConcurrentVMs
	}
	return cfg.MaxRunners
}

func loadSanitizedBudgetAndKillSwitch(cfgPath string, cfg rawControllerConfig, pc rawProviderConfig, now time.Time) (*BudgetView, *KillSwitchView) {
	b := pc.Budget
	var ledger *rawSpendLedger
	if b != nil {
		if ledgerPath := strings.TrimSpace(b.LocalLedgerFile); ledgerPath != "" {
			if !filepath.IsAbs(ledgerPath) && cfgPath != "" {
				ledgerPath = filepath.Join(filepath.Dir(cfgPath), ledgerPath)
			}
			if raw, err := os.ReadFile(ledgerPath); err == nil {
				var parsed rawSpendLedger
				if json.Unmarshal(raw, &parsed) == nil {
					ledger = &parsed
				}
			}
		}
	}

	killSwitch := extractKillSwitch(pc, b, ledger)
	if b == nil && cfg.DailySpendCapUSD <= 0 && cfg.MonthlySpendCapUSD <= 0 {
		return nil, killSwitch
	}

	view := &BudgetView{}
	if b != nil {
		view.BudgetName = strings.TrimSpace(b.BudgetName)
		view.BudgetLimitUSD = b.BudgetLimitUSD
		view.MaxSpendUSD = b.MaxSpendUSD
		view.DailyLimitUSD = b.DailySpendLimitUSD
		if ledger != nil {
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
			if ledger.GCPReportedUSD > eff {
				eff = ledger.GCPReportedUSD
			}
			if ledger.ReportedUSD > eff {
				eff = ledger.ReportedUSD
			}
			if tracked > eff {
				eff = tracked
			}
			view.DailySpendUSD = math.Round(view.DailySpendUSD*100) / 100
			view.EffectiveSpendUSD = math.Round(eff*100) / 100
			updatedAt := ledger.LastUpdated
			if updatedAt.IsZero() && !ledger.LastPollAt.IsZero() {
				updatedAt = ledger.LastPollAt
			}
			view.UpdatedAt = updatedAt
		}
		if strings.TrimSpace(b.LocalLedgerFile) != "" {
			view.Stale = isBudgetStale(view.UpdatedAt, b.PollIntervalSeconds, now)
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
		(b != nil && b.MaxBudgetPercent > 0 && view.BudgetLimitUSD > 0 && view.PercentUsed >= b.MaxBudgetPercent) ||
		(view.BudgetLimitUSD > 0 && view.EffectiveSpendUSD >= view.BudgetLimitUSD) {
		view.LimitReached = true
	}
	return view, killSwitch
}

func extractKillSwitch(pc rawProviderConfig, b *rawBudgetConfig, ledger *rawSpendLedger) *KillSwitchView {
	ksCfg := pc.KillSwitch
	if ksCfg == nil {
		ksCfg = pc.KillSwitchAlt
	}
	hasData := ksCfg != nil || pc.BillingEnabled != nil
	if b != nil && (b.BillingEnabled != nil || b.RequireBillingEnabled != nil || b.KillSwitchEnabled != nil || b.KillswitchEnabled != nil ||
		strings.TrimSpace(b.KillSwitchState) != "" || b.NetSpendLimitUSD > 0 || b.KillSwitchThresholdUSD > 0 || b.CreditsOnly) {
		hasData = true
	}
	if ledger != nil && (ledger.BillingEnabled != nil || ledger.KillSwitchTriggered || ledger.KillswitchTriggered ||
		strings.TrimSpace(ledger.KillSwitchState) != "") {
		hasData = true
	}
	if !hasData {
		return nil
	}

	view := &KillSwitchView{}
	if ksCfg != nil {
		if ksCfg.Enabled != nil {
			view.Enabled = *ksCfg.Enabled
		}
		if ksCfg.BillingEnabled != nil {
			v := *ksCfg.BillingEnabled
			view.BillingEnabled = &v
		}
		if ksCfg.Triggered {
			view.Triggered = true
		}
		if s := strings.TrimSpace(ksCfg.State); s != "" {
			view.State = strings.ToLower(s)
		}
		if ksCfg.ThresholdUSD > 0 {
			view.ThresholdUSD = ksCfg.ThresholdUSD
		}
	}
	if pc.BillingEnabled != nil {
		v := *pc.BillingEnabled
		view.BillingEnabled = &v
	}
	if b != nil {
		if b.KillSwitchEnabled != nil {
			view.Enabled = *b.KillSwitchEnabled
		} else if b.KillswitchEnabled != nil {
			view.Enabled = *b.KillswitchEnabled
		} else if b.RequireBillingEnabled != nil && *b.RequireBillingEnabled {
			view.Enabled = true
		} else if b.CreditsOnly || b.NetSpendLimitUSD > 0 || b.KillSwitchThresholdUSD > 0 {
			view.Enabled = true
		}
		if b.BillingEnabled != nil {
			v := *b.BillingEnabled
			view.BillingEnabled = &v
		}
		if s := strings.TrimSpace(b.KillSwitchState); s != "" {
			view.State = strings.ToLower(s)
		}
		if view.ThresholdUSD <= 0 {
			if b.KillSwitchThresholdUSD > 0 {
				view.ThresholdUSD = b.KillSwitchThresholdUSD
			} else if b.NetSpendLimitUSD > 0 {
				view.ThresholdUSD = b.NetSpendLimitUSD
			}
		}
	}
	if ledger != nil {
		if ledger.BillingEnabled != nil {
			v := *ledger.BillingEnabled
			view.BillingEnabled = &v
		}
		if ledger.KillSwitchTriggered || ledger.KillswitchTriggered {
			view.Triggered = true
		}
		if s := strings.TrimSpace(ledger.KillSwitchState); s != "" {
			view.State = strings.ToLower(s)
		}
	}

	if view.BillingEnabled != nil && !*view.BillingEnabled {
		view.Triggered = true
		if view.State == "" || view.State == "armed" || view.State == "active" {
			view.State = "billing_unlinked"
		}
	} else if view.Triggered {
		if view.State == "" {
			view.State = "triggered"
		}
	} else if view.State == "" {
		if view.Enabled {
			view.State = "armed"
		} else if view.BillingEnabled != nil && *view.BillingEnabled {
			view.State = "billing_active"
		}
	}
	return view
}
