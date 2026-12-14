// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const (
	providerName                     = "azure"
	defaultNamePrefix                = "ra8-az-"
	defaultNSGNamePrefix             = "nsg-ra8ci-runners-"
	defaultCores                     = 4
	defaultMemoryMB                  = 16384
	defaultSSHPort                   = 22
	defaultCooldownSeconds           = 30
	defaultAllocationCooldownSeconds = 120
	defaultOpTimeoutSeconds          = 600
	defaultBudgetPollSeconds         = 300
)

var (
	uuidPattern          = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	azureLocationRegexp  = regexp.MustCompile(`^[a-z][a-z0-9]{1,39}$`)
	azureRGNameRegexp    = regexp.MustCompile(`^[A-Za-z0-9._()-]{1,90}$`)
	azureVMSizeRegexp    = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,64}$`)
	vcpuCountFromSize    = regexp.MustCompile(`^[A-Za-z]+([0-9]+)`)
	galleryImageRegexp   = regexp.MustCompile(`^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/Microsoft\.Compute/galleries/([^/]+)/images/([^/]+)(?:/versions/([^/]+))?$`)
	subnetIDRegexp       = regexp.MustCompile(`^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/Microsoft\.Network/virtualNetworks/([^/]+)/subnets/([^/]+)$`)
	budgetNameRegexp     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,63}$`)
	azureNSGPrefixRegexp = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$`)
)

var disallowedAzureAdminUsers = map[string]bool{
	"administrator": true, "admin": true, "user": true, "user1": true,
	"test": true, "user2": true, "test1": true, "user3": true, "admin1": true,
	"1": true, "123": true, "a": true, "actuser": true, "adm": true,
	"admin2": true, "aspnet": true, "backup": true, "console": true,
	"david": true, "guest": true, "john": true, "owner": true, "root": true,
	"server": true, "sql": true, "support": true, "sys": true, "test2": true,
	"test3": true, "user4": true, "user5": true,
}

// RegionConfig defines one Azure regional runner pool entry.
type RegionConfig struct {
	Location             string `json:"location"`
	ResourceGroup        string `json:"resource_group"`
	SubnetID             string `json:"subnet_id"`
	VMSize               string `json:"vm_size"`
	MaxVCPUs             int    `json:"max_vcpus"`
	VCPUsPerVM           int    `json:"vcpus_per_vm,omitempty"`
	EphemeralOSPlacement string `json:"ephemeral_os_placement,omitempty"`
	OSDiskSizeGB         int32  `json:"os_disk_size_gb,omitempty"`
	PublicIP             bool   `json:"public_ip,omitempty"`
	PublicIPSKU          string `json:"public_ip_sku,omitempty"`
	NSGID                string `json:"nsg_id,omitempty"`

	parsedSubnet subnetRef
}

// InstanceOverride lets operators override per-slot naming or user settings.
type InstanceOverride struct {
	Name       string `json:"name,omitempty"`
	RunnerName string `json:"runner_name,omitempty"`
	UserName   string `json:"user_name,omitempty"`
	Cores      int    `json:"cores,omitempty"`
	MemoryMB   int    `json:"memory_mb,omitempty"`
}

// ProviderConfig is the validated provider_config schema for the "azure" driver.
type ProviderConfig struct {
	SubscriptionID            string                      `json:"subscription_id"`
	TenantID                  string                      `json:"tenant_id,omitempty"`
	SPCredentialsFile         string                      `json:"sp_credentials_file,omitempty"`
	GalleryImageID            string                      `json:"gallery_image_id"`
	TemplateName              string                      `json:"template_name,omitempty"`
	UserName                  string                      `json:"user_name"`
	GuestOS                   string                      `json:"guest_os"`
	AllowedGuestOS            []string                    `json:"allowed_guest_os,omitempty"`
	MaxConcurrentVMs          int                         `json:"max_concurrent_vms,omitempty"`
	MaxTotalVCPUs             int                         `json:"max_total_vcpus,omitempty"`
	Regions                   []RegionConfig              `json:"regions"`
	AllowedSlots              []string                    `json:"allowed_slots,omitempty"`
	AutoSlots                 bool                        `json:"auto_slots,omitempty"`
	SlotPrefix                string                      `json:"slot_prefix,omitempty"`
	NamePrefix                string                      `json:"name_prefix,omitempty"`
	ScaleSet                  string                      `json:"scale_set,omitempty"`
	Cores                     int                         `json:"cores,omitempty"`
	MemoryMB                  int                         `json:"memory_mb,omitempty"`
	SSHPort                   int                         `json:"ssh_port,omitempty"`
	PreferPrivateIP           bool                        `json:"prefer_private_ip,omitempty"`
	AutoSyncSSHCIDR           bool                        `json:"auto_sync_ssh_cidr,omitempty"`
	NSGNamePrefix             string                      `json:"nsg_name_prefix,omitempty"`
	CooldownSeconds           int                         `json:"cooldown_seconds,omitempty"`
	AllocationCooldownSeconds int                         `json:"allocation_cooldown_seconds,omitempty"`
	OperationTimeoutSeconds   int                         `json:"operation_timeout_seconds,omitempty"`
	UseSpot                   bool                        `json:"use_spot,omitempty"`
	Labels                    map[string]string           `json:"labels,omitempty"`
	Instances                 map[string]InstanceOverride `json:"instances,omitempty"`
	Budget                    *BudgetConfig               `json:"budget,omitempty"`

	parsedImage galleryImageRef
}

// BudgetConfig configures real-time Azure budget tracking and client-side spend caps.
type BudgetConfig struct {
	BudgetName          string             `json:"budget_name,omitempty"`
	BudgetLimitUSD      float64            `json:"budget_limit_usd,omitempty"`
	MaxSpendUSD         float64            `json:"max_spend_usd,omitempty"`
	MaxBudgetPercent    float64            `json:"max_budget_percent,omitempty"`
	DailySpendLimitUSD  float64            `json:"daily_spend_limit_usd,omitempty"`
	PollIntervalSeconds int                `json:"poll_interval_seconds,omitempty"`
	LocalLedgerFile     string             `json:"local_ledger_file,omitempty"`
	SKUHourlyRatesUSD   map[string]float64 `json:"sku_hourly_rates_usd,omitempty"`
}

type galleryImageRef struct {
	SubscriptionID string
	ResourceGroup  string
	GalleryName    string
	ImageName      string
	Version        string
}

type subnetRef struct {
	SubscriptionID string
	ResourceGroup  string
	VNetName       string
	SubnetName     string
}

type spCredentials struct {
	ClientID       string
	ClientSecret   string
	TenantID       string
	SubscriptionID string
}

func decodeProviderConfig(raw json.RawMessage) (ProviderConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg ProviderConfig
	if err := dec.Decode(&cfg); err != nil {
		return ProviderConfig{}, fmt.Errorf("%w: decode azure provider_config: %v", ErrInvalid, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ProviderConfig{}, fmt.Errorf("%w: azure provider_config contains trailing JSON data", ErrInvalid)
	}
	return cfg, nil
}

func parseGalleryImageID(raw string) (galleryImageRef, error) {
	m := galleryImageRegexp.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return galleryImageRef{}, fmt.Errorf("%w: gallery_image_id must be a valid Azure Compute Gallery image or version resource ID", ErrInvalid)
	}
	return galleryImageRef{
		SubscriptionID: m[1],
		ResourceGroup:  m[2],
		GalleryName:    m[3],
		ImageName:      m[4],
		Version:        m[5],
	}, nil
}

func parseSubnetID(raw string) (subnetRef, error) {
	m := subnetIDRegexp.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return subnetRef{}, fmt.Errorf("%w: subnet_id must be a valid Azure VNet subnet resource ID", ErrInvalid)
	}
	return subnetRef{
		SubscriptionID: m[1],
		ResourceGroup:  m[2],
		VNetName:       m[3],
		SubnetName:     m[4],
	}, nil
}

func inferVCPUs(vmSize string, fallback int) int {
	parts := strings.Split(vmSize, "_")
	if len(parts) >= 2 {
		if m := vcpuCountFromSize.FindStringSubmatch(parts[1]); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	if fallback > 0 {
		return fallback
	}
	return defaultCores
}

func deriveTemplateID(ref galleryImageRef, raw string) string {
	candidate := ref.GalleryName + "/" + ref.ImageName
	if ref.Version != "" {
		candidate += "/" + ref.Version
	}
	if scaleset.ValidInstanceID(candidate) {
		return candidate
	}
	sum := sha256.Sum256([]byte(raw))
	return "az-img-" + hex.EncodeToString(sum[:8])
}

func sanitizeVMName(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(raw) {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if isAlnum {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "azure-runner"
	}
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

func validateAndNormalizeConfig(cfg *ProviderConfig) error {
	if cfg.UseSpot {
		return fmt.Errorf("%w: Spot VMs are prohibited by default cost/reliability policy", ErrInvalid)
	}
	cfg.SubscriptionID = strings.TrimSpace(cfg.SubscriptionID)
	if !uuidPattern.MatchString(cfg.SubscriptionID) {
		return fmt.Errorf("%w: subscription_id must be a valid UUID", ErrInvalid)
	}
	cfg.TenantID = strings.TrimSpace(cfg.TenantID)
	if cfg.TenantID != "" && !uuidPattern.MatchString(cfg.TenantID) {
		return fmt.Errorf("%w: tenant_id must be a valid UUID", ErrInvalid)
	}
	cfg.SPCredentialsFile = strings.TrimSpace(cfg.SPCredentialsFile)
	if cfg.SPCredentialsFile != "" && !filepath.IsAbs(cfg.SPCredentialsFile) {
		return fmt.Errorf("%w: sp_credentials_file must be an absolute path", ErrInvalid)
	}
	cfg.GuestOS = strings.ToLower(strings.TrimSpace(cfg.GuestOS))
	if !scaleset.ValidGuestOS(cfg.GuestOS) {
		return fmt.Errorf("%w: guest_os must be linux or windows", ErrInvalid)
	}
	allowedOS, err := scaleset.NormalizeAllowedGuestOS(cfg.AllowedGuestOS)
	if err != nil {
		return fmt.Errorf("%w: azure %v", ErrInvalid, err)
	}
	cfg.AllowedGuestOS = allowedOS
	if !scaleset.GuestOSAllowed(cfg.GuestOS, cfg.AllowedGuestOS) {
		return fmt.Errorf("%w: azure guest_os %q is not allowed by allowed_guest_os %v", ErrInvalid, cfg.GuestOS, cfg.AllowedGuestOS)
	}
	cfg.UserName = strings.TrimSpace(cfg.UserName)
	if !scaleset.ValidUserName(cfg.UserName) || disallowedAzureAdminUsers[strings.ToLower(cfg.UserName)] {
		return fmt.Errorf("%w: user_name %q is invalid or disallowed by Azure", ErrInvalid, cfg.UserName)
	}
	if cfg.GuestOS == "windows" && len(cfg.UserName) > 20 {
		return fmt.Errorf("%w: Windows user_name %q exceeds 20 characters", ErrInvalid, cfg.UserName)
	}

	imgRef, err := parseGalleryImageID(cfg.GalleryImageID)
	if err != nil {
		return err
	}
	cfg.GalleryImageID = strings.TrimSpace(cfg.GalleryImageID)
	cfg.parsedImage = imgRef

	if cfg.TemplateName == "" {
		cfg.TemplateName = sanitizeVMName(imgRef.ImageName)
	}
	if !scaleset.ValidVMName(cfg.TemplateName) {
		return fmt.Errorf("%w: template_name %q is invalid", ErrInvalid, cfg.TemplateName)
	}

	if cfg.NamePrefix == "" {
		cfg.NamePrefix = defaultNamePrefix
	}
	if !scaleset.ValidVMName(strings.TrimRight(cfg.NamePrefix, "-") + "0") {
		return fmt.Errorf("%w: name_prefix %q cannot form valid VM names", ErrInvalid, cfg.NamePrefix)
	}
	cfg.NSGNamePrefix = strings.TrimSpace(cfg.NSGNamePrefix)
	if cfg.NSGNamePrefix == "" {
		cfg.NSGNamePrefix = defaultNSGNamePrefix
	}
	if !azureNSGPrefixRegexp.MatchString(cfg.NSGNamePrefix) {
		return fmt.Errorf("%w: nsg_name_prefix %q is invalid", ErrInvalid, cfg.NSGNamePrefix)
	}
	if cfg.Cores == 0 {
		cfg.Cores = defaultCores
	}
	if cfg.Cores < 1 || cfg.Cores > 128 {
		return fmt.Errorf("%w: cores %d out of range [1,128]", ErrInvalid, cfg.Cores)
	}
	if cfg.MemoryMB == 0 {
		cfg.MemoryMB = defaultMemoryMB
	}
	if cfg.MemoryMB < 512 || cfg.MemoryMB > 1048576 {
		return fmt.Errorf("%w: memory_mb %d out of range", ErrInvalid, cfg.MemoryMB)
	}
	if cfg.SSHPort == 0 {
		cfg.SSHPort = defaultSSHPort
	}
	if cfg.SSHPort < 1 || cfg.SSHPort > 65535 {
		return fmt.Errorf("%w: ssh_port %d out of range", ErrInvalid, cfg.SSHPort)
	}
	if cfg.CooldownSeconds == 0 {
		cfg.CooldownSeconds = defaultCooldownSeconds
	}
	if cfg.CooldownSeconds < 0 || cfg.CooldownSeconds > 3600 {
		return fmt.Errorf("%w: cooldown_seconds %d out of range", ErrInvalid, cfg.CooldownSeconds)
	}
	if cfg.AllocationCooldownSeconds == 0 {
		cfg.AllocationCooldownSeconds = max(defaultAllocationCooldownSeconds, cfg.CooldownSeconds)
	}
	if cfg.AllocationCooldownSeconds < 0 || cfg.AllocationCooldownSeconds > 3600 {
		return fmt.Errorf("%w: allocation_cooldown_seconds %d out of range", ErrInvalid, cfg.AllocationCooldownSeconds)
	}
	if cfg.OperationTimeoutSeconds == 0 {
		cfg.OperationTimeoutSeconds = defaultOpTimeoutSeconds
	}
	if cfg.OperationTimeoutSeconds < 30 || cfg.OperationTimeoutSeconds > 3600 {
		return fmt.Errorf("%w: operation_timeout_seconds %d out of range", ErrInvalid, cfg.OperationTimeoutSeconds)
	}
	if cfg.MaxConcurrentVMs < 0 {
		return fmt.Errorf("%w: max_concurrent_vms must be >= 0", ErrInvalid)
	}
	cfg.SlotPrefix = strings.TrimSpace(cfg.SlotPrefix)
	autoDerive := (cfg.AutoSlots || cfg.SlotPrefix != "") && cfg.MaxConcurrentVMs > 0
	if autoDerive && len(cfg.AllowedSlots) == 0 {
		slots := make([]string, 0, cfg.MaxConcurrentVMs)
		for i := 1; i <= cfg.MaxConcurrentVMs; i++ {
			if cfg.GuestOS == "windows" && cfg.SlotPrefix == "" {
				slots = append(slots, fmt.Sprintf("%02d", i))
				continue
			}
			prefix := cfg.SlotPrefix
			if prefix == "" {
				prefix = "az-"
			}
			slots = append(slots, fmt.Sprintf("%s%d", prefix, i))
		}
		cfg.AllowedSlots = slots
	}
	if autoDerive && cfg.MaxTotalVCPUs == 0 {
		cfg.MaxTotalVCPUs = cfg.MaxConcurrentVMs * cfg.Cores
	}
	if cfg.MaxTotalVCPUs <= 0 {
		return fmt.Errorf("%w: max_total_vcpus must be > 0", ErrInvalid)
	}
	if len(cfg.Regions) == 0 {
		return fmt.Errorf("%w: at least one region is required", ErrInvalid)
	}
	seenRegions := make(map[string]bool, len(cfg.Regions))
	for i := range cfg.Regions {
		r := &cfg.Regions[i]
		r.Location = strings.ToLower(strings.TrimSpace(r.Location))
		if !azureLocationRegexp.MatchString(r.Location) {
			return fmt.Errorf("%w: invalid region location %q", ErrInvalid, r.Location)
		}
		if seenRegions[r.Location] {
			return fmt.Errorf("%w: duplicate region %q", ErrInvalid, r.Location)
		}
		seenRegions[r.Location] = true
		r.ResourceGroup = strings.TrimSpace(r.ResourceGroup)
		if !azureRGNameRegexp.MatchString(r.ResourceGroup) {
			return fmt.Errorf("%w: invalid resource_group %q in region %s", ErrInvalid, r.ResourceGroup, r.Location)
		}
		subRef, err := parseSubnetID(r.SubnetID)
		if err != nil {
			return fmt.Errorf("%w (region %s)", err, r.Location)
		}
		if !strings.EqualFold(subRef.SubscriptionID, cfg.SubscriptionID) {
			return fmt.Errorf("%w: region %s subnet subscription %s differs from subscription_id %s",
				ErrInvalid, r.Location, subRef.SubscriptionID, cfg.SubscriptionID)
		}
		r.parsedSubnet = subRef
		r.VMSize = strings.TrimSpace(r.VMSize)
		if !azureVMSizeRegexp.MatchString(r.VMSize) {
			return fmt.Errorf("%w: invalid vm_size %q in region %s", ErrInvalid, r.VMSize, r.Location)
		}
		if r.MaxVCPUs <= 0 {
			return fmt.Errorf("%w: region %s max_vcpus must be > 0", ErrInvalid, r.Location)
		}
		if r.VCPUsPerVM == 0 {
			r.VCPUsPerVM = inferVCPUs(r.VMSize, cfg.Cores)
		}
		if r.VCPUsPerVM <= 0 || r.VCPUsPerVM > r.MaxVCPUs {
			return fmt.Errorf("%w: region %s vcpus_per_vm (%d) must be in [1, max_vcpus=%d]",
				ErrInvalid, r.Location, r.VCPUsPerVM, r.MaxVCPUs)
		}
		switch r.EphemeralOSPlacement {
		case "", "NvmeDisk", "ResourceDisk", "CacheDisk":
		default:
			return fmt.Errorf("%w: region %s ephemeral_os_placement %q must be NvmeDisk, ResourceDisk, or CacheDisk",
				ErrInvalid, r.Location, r.EphemeralOSPlacement)
		}
		if r.OSDiskSizeGB < 0 || r.OSDiskSizeGB > 4095 {
			return fmt.Errorf("%w: region %s os_disk_size_gb %d out of range", ErrInvalid, r.Location, r.OSDiskSizeGB)
		}
		if r.PublicIP {
			if r.PublicIPSKU == "" {
				r.PublicIPSKU = "Standard"
			}
			if r.PublicIPSKU != "Standard" && r.PublicIPSKU != "Basic" {
				return fmt.Errorf("%w: region %s public_ip_sku %q must be Standard or Basic", ErrInvalid, r.Location, r.PublicIPSKU)
			}
		}
	}

	if len(cfg.AllowedSlots) == 0 {
		return fmt.Errorf("%w: allowed_slots must not be empty", ErrInvalid)
	}
	if cfg.MaxConcurrentVMs < 0 {
		return fmt.Errorf("%w: max_concurrent_vms must be >= 0", ErrInvalid)
	}
	if cfg.MaxConcurrentVMs == 0 {
		cfg.MaxConcurrentVMs = len(cfg.AllowedSlots)
	}
	if err := validateBudgetConfig(cfg.Budget); err != nil {
		return err
	}
	return nil
}

func validateBudgetConfig(b *BudgetConfig) error {
	if b == nil {
		return nil
	}
	b.BudgetName = strings.TrimSpace(b.BudgetName)
	if b.BudgetName != "" && !budgetNameRegexp.MatchString(b.BudgetName) {
		return fmt.Errorf("%w: budget.budget_name %q is invalid", ErrInvalid, b.BudgetName)
	}
	for name, v := range map[string]float64{
		"budget.budget_limit_usd":      b.BudgetLimitUSD,
		"budget.max_spend_usd":         b.MaxSpendUSD,
		"budget.max_budget_percent":    b.MaxBudgetPercent,
		"budget.daily_spend_limit_usd": b.DailySpendLimitUSD,
	} {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("%w: %s must be a finite number >= 0", ErrInvalid, name)
		}
	}
	if b.MaxBudgetPercent > 100 {
		return fmt.Errorf("%w: budget.max_budget_percent %.2f must be <= 100", ErrInvalid, b.MaxBudgetPercent)
	}
	if b.MaxBudgetPercent > 0 && b.BudgetLimitUSD == 0 && b.BudgetName == "" {
		return fmt.Errorf("%w: budget.max_budget_percent requires budget_limit_usd or budget_name", ErrInvalid)
	}
	if b.PollIntervalSeconds == 0 {
		b.PollIntervalSeconds = defaultBudgetPollSeconds
	}
	if b.PollIntervalSeconds < 0 || b.PollIntervalSeconds > 86400 {
		return fmt.Errorf("%w: budget.poll_interval_seconds %d out of range [1,86400]", ErrInvalid, b.PollIntervalSeconds)
	}
	b.LocalLedgerFile = strings.TrimSpace(b.LocalLedgerFile)
	if b.LocalLedgerFile != "" && !filepath.IsAbs(b.LocalLedgerFile) {
		return fmt.Errorf("%w: budget.local_ledger_file must be an absolute path", ErrInvalid)
	}
	for sku, rate := range b.SKUHourlyRatesUSD {
		if strings.TrimSpace(sku) == "" {
			return fmt.Errorf("%w: budget.sku_hourly_rates_usd contains empty SKU name", ErrInvalid)
		}
		if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
			return fmt.Errorf("%w: budget.sku_hourly_rates_usd[%q] must be finite and >= 0", ErrInvalid, sku)
		}
	}
	return nil
}

func resolveSlotProfile(cfg ProviderConfig, slot string) (labsupply.RunnerProfile, error) {
	ov := cfg.Instances[slot]
	name := strings.TrimSpace(ov.Name)
	if name == "" {
		name = sanitizeVMName(cfg.NamePrefix + slot)
	}
	if !scaleset.ValidVMName(name) {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid VM name %q for slot %q", ErrInvalid, name, slot)
	}
	runnerName := strings.TrimSpace(ov.RunnerName)
	if runnerName == "" {
		runnerName = sanitizeVMName("runner-" + slot)
	}
	if !scaleset.ValidVMName(runnerName) {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid runner name %q for slot %q", ErrInvalid, runnerName, slot)
	}
	user := strings.TrimSpace(ov.UserName)
	if user == "" {
		user = cfg.UserName
	}
	if !scaleset.ValidUserName(user) || disallowedAzureAdminUsers[strings.ToLower(user)] {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid guest user %q for slot %q", ErrInvalid, user, slot)
	}
	cores, mem := cfg.Cores, cfg.MemoryMB
	if ov.Cores != 0 {
		cores = ov.Cores
	}
	if ov.MemoryMB != 0 {
		mem = ov.MemoryMB
	}
	if cores < 1 || cores > 128 || mem < 512 || mem > 1048576 {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid sizing for slot %q", ErrInvalid, slot)
	}
	return labsupply.RunnerProfile{
		InstanceID: slot,
		GuestOS:    cfg.GuestOS,
		Name:       name,
		RunnerName: runnerName,
		UserName:   user,
		Cores:      cores,
		MemoryMB:   mem,
		Labels:     maps.Clone(cfg.Labels),
	}, nil
}

func resolveProviderTopology(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	cfg, err := decodeProviderConfig(raw)
	if err != nil {
		return labsupply.ResolvedTopology{}, err
	}
	if err := validateAndNormalizeConfig(&cfg); err != nil {
		return labsupply.ResolvedTopology{}, err
	}
	templateID := deriveTemplateID(cfg.parsedImage, cfg.GalleryImageID)
	seenSlots := make(map[string]bool, len(cfg.AllowedSlots))
	usedNames := make(map[string]bool, len(cfg.AllowedSlots))
	usedRunners := make(map[string]bool, len(cfg.AllowedSlots))
	ids := make([]string, 0, len(cfg.AllowedSlots))
	profiles := make(map[string]labsupply.RunnerProfile, len(cfg.AllowedSlots))
	for _, rawSlot := range cfg.AllowedSlots {
		slot := strings.TrimSpace(rawSlot)
		if !scaleset.ValidInstanceID(slot) || slot == templateID {
			return labsupply.ResolvedTopology{}, fmt.Errorf("%w: invalid slot ID %q", ErrInvalid, rawSlot)
		}
		if seenSlots[slot] {
			return labsupply.ResolvedTopology{}, fmt.Errorf("%w: duplicate slot ID %q", ErrInvalid, slot)
		}
		seenSlots[slot] = true
		prof, err := resolveSlotProfile(cfg, slot)
		if err != nil {
			return labsupply.ResolvedTopology{}, err
		}
		if usedNames[prof.Name] {
			return labsupply.ResolvedTopology{}, fmt.Errorf("%w: duplicate VM name %q", ErrInvalid, prof.Name)
		}
		if usedRunners[prof.RunnerName] {
			return labsupply.ResolvedTopology{}, fmt.Errorf("%w: duplicate runner name %q", ErrInvalid, prof.RunnerName)
		}
		usedNames[prof.Name] = true
		usedRunners[prof.RunnerName] = true
		ids = append(ids, slot)
		profiles[slot] = prof
	}
	cfg.AllowedSlots = ids

	poolLocation := cfg.Regions[0].Location
	if len(cfg.Regions) > 1 {
		poolLocation = "azure-us"
	}
	storageKind := "managed"
	for _, r := range cfg.Regions {
		if r.EphemeralOSPlacement != "" {
			storageKind = "ephemeral"
			break
		}
	}

	return labsupply.ResolvedTopology{
		Provider:       providerName,
		GuestOS:        cfg.GuestOS,
		Location:       poolLocation,
		Scope:          cfg.SubscriptionID,
		Storage:        storageKind,
		Network:        "azure-vnet",
		TemplateID:     templateID,
		TemplateName:   cfg.TemplateName,
		InstanceIDs:    ids,
		Profiles:       profiles,
		Labels:         maps.Clone(cfg.Labels),
		ProviderParsed: &cfg,
	}, nil
}

func loadSPCredentials(path string) (spCredentials, error) {
	if err := privatefile.Check(path); err != nil {
		return spCredentials{}, fmt.Errorf("%w: sp_credentials_file policy: %v", ErrDenied, err)
	}
	data, err := os.ReadFile(path)
	defer clear(data)
	if err != nil {
		return spCredentials{}, fmt.Errorf("%w: read sp_credentials_file: %v", ErrDenied, err)
	}
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return spCredentials{}, fmt.Errorf("%w: parse sp_credentials_file: %v", ErrInvalid, err)
	}
	first := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(raw[k]); v != "" {
				return v
			}
		}
		return ""
	}
	creds := spCredentials{
		ClientID:       first("clientId", "appId", "client_id"),
		ClientSecret:   first("clientSecret", "password", "client_secret"),
		TenantID:       first("tenantId", "tenant", "tenant_id"),
		SubscriptionID: first("subscriptionId", "subscription_id"),
	}
	if creds.ClientID == "" || creds.ClientSecret == "" || creds.TenantID == "" {
		return spCredentials{}, fmt.Errorf("%w: sp_credentials_file missing clientId/appId, clientSecret/password, or tenantId/tenant", ErrInvalid)
	}
	return creds, nil
}

func (c ProviderConfig) cooldownDuration() time.Duration {
	return time.Duration(c.CooldownSeconds) * time.Second
}

func (c ProviderConfig) allocationCooldownDuration() time.Duration {
	return time.Duration(c.AllocationCooldownSeconds) * time.Second
}

func (c ProviderConfig) operationTimeout() time.Duration {
	return time.Duration(c.OperationTimeoutSeconds) * time.Second
}

func (c ProviderConfig) nsgNameForRegion(region RegionConfig) string {
	prefix := c.NSGNamePrefix
	if prefix == "" {
		prefix = defaultNSGNamePrefix
	}
	return prefix + region.Location
}
