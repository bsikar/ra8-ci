// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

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
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const (
	providerName                     = "gcp"
	defaultRegion                    = "us-central1"
	defaultProvisioningModel         = "SPOT"
	defaultTerminationAction         = "DELETE"
	defaultMaxRunDurationSeconds     = int64(5400)
	defaultBootDiskSizeGB            = int64(100)
	defaultBootDiskType              = "pd-balanced"
	defaultNetwork                   = "default"
	defaultNamePrefix                = "ra8-gcp-"
	defaultSlotPrefix                = "gcp-"
	defaultCores                     = 4
	defaultMemoryMB                  = 16384
	defaultSSHPort                   = 22
	defaultCooldownSeconds           = 30
	defaultAllocationCooldownSeconds = 120
	defaultOpTimeoutSeconds          = 600
	defaultBudgetPollSeconds         = 60
	defaultRunnerSAScope             = "https://www.googleapis.com/auth/logging.write"
	disallowedCloudPlatformScope     = "https://www.googleapis.com/auth/cloud-platform"
)

var (
	gcpProjectRegexp     = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	gcpRegionRegexp      = regexp.MustCompile(`^[a-z]+-[a-z0-9]+[0-9]$`)
	gcpZoneRegexp        = regexp.MustCompile(`^[a-z]+-[a-z0-9]+[0-9]-[a-z]$`)
	gcpMachineTypeRegexp = regexp.MustCompile(`^[a-z][a-z0-9-]{2,62}$`)
	gcpSimpleNameRegexp  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	gcpLabelKeyRegexp    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	gcpLabelValRegexp    = regexp.MustCompile(`^[a-z0-9_-]{0,63}$`)
	gcpEmailRegexp       = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	gcpImageFullRegexp   = regexp.MustCompile(`^(?:https://www\.googleapis\.com/compute/v1/)?projects/([^/]+)/global/images/([^/]+)$`)
	gcpFamilyFullRegexp  = regexp.MustCompile(`^(?:https://www\.googleapis\.com/compute/v1/)?projects/([^/]+)/global/images/family/([^/]+)$`)
	gcpNetworkFullRegexp = regexp.MustCompile(`^(?:https://www\.googleapis\.com/compute/v1/)?projects/([^/]+)/global/networks/([^/]+)$`)
	gcpSubnetFullRegexp  = regexp.MustCompile(`^(?:https://www\.googleapis\.com/compute/v1/)?projects/([^/]+)/regions/([^/]+)/subnetworks/([^/]+)$`)
	budgetNameRegexp     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	billingAccountRegexp = regexp.MustCompile(`^billingAccounts/[A-Za-z0-9-]+$`)
)

var allowedBootDiskTypes = map[string]bool{
	"pd-balanced":          true,
	"pd-ssd":               true,
	"pd-standard":          true,
	"hyperdisk-balanced":   true,
	"hyperdisk-extreme":    true,
	"hyperdisk-throughput": true,
}

// InstanceOverride lets operators override per-slot naming or sizing settings.
type InstanceOverride struct {
	Name       string `json:"name,omitempty"`
	RunnerName string `json:"runner_name,omitempty"`
	UserName   string `json:"user_name,omitempty"`
	Cores      int    `json:"cores,omitempty"`
	MemoryMB   int    `json:"memory_mb,omitempty"`
}

// ProviderConfig is the validated provider_config schema for the "gcp" driver.
type ProviderConfig struct {
	ProjectID                 string                      `json:"project_id"`
	Region                    string                      `json:"region,omitempty"`
	Zones                     []string                    `json:"zones,omitempty"`
	MachineType               string                      `json:"machine_type"`
	ProvisioningModel         string                      `json:"provisioning_model,omitempty"`
	InstanceTerminationAction string                      `json:"instance_termination_action,omitempty"`
	MaxRunDurationSeconds     int64                       `json:"max_run_duration_seconds,omitempty"`
	BootDiskSizeGB            int64                       `json:"boot_disk_size_gb,omitempty"`
	BootDiskType              string                      `json:"boot_disk_type,omitempty"`
	SourceImage               string                      `json:"source_image,omitempty"`
	SourceImageFamily         string                      `json:"source_image_family,omitempty"`
	ImageProject              string                      `json:"image_project,omitempty"`
	TemplateName              string                      `json:"template_name,omitempty"`
	Network                   string                      `json:"network,omitempty"`
	Subnetwork                string                      `json:"subnetwork,omitempty"`
	NetworkTags               []string                    `json:"network_tags,omitempty"`
	AssignExternalIP          *bool                       `json:"assign_external_ip,omitempty"`
	PreferPrivateIP           bool                        `json:"prefer_private_ip,omitempty"`
	ServiceAccountEmail       string                      `json:"service_account_email,omitempty"`
	ServiceAccountScopes      []string                    `json:"service_account_scopes,omitempty"`
	CredentialsFile           string                      `json:"credentials_file,omitempty"`
	UserName                  string                      `json:"user_name"`
	GuestOS                   string                      `json:"guest_os"`
	AllowedGuestOS            []string                    `json:"allowed_guest_os,omitempty"`
	MaxConcurrentVMs          int                         `json:"max_concurrent_vms,omitempty"`
	MaxTotalVCPUs             int                         `json:"max_total_vcpus,omitempty"`
	AllowedSlots              []string                    `json:"allowed_slots,omitempty"`
	AutoSlots                 bool                        `json:"auto_slots,omitempty"`
	SlotPrefix                string                      `json:"slot_prefix,omitempty"`
	NamePrefix                string                      `json:"name_prefix,omitempty"`
	ScaleSet                  string                      `json:"scale_set,omitempty"`
	Cores                     int                         `json:"cores,omitempty"`
	MemoryMB                  int                         `json:"memory_mb,omitempty"`
	SSHPort                   int                         `json:"ssh_port,omitempty"`
	CooldownSeconds           int                         `json:"cooldown_seconds,omitempty"`
	AllocationCooldownSeconds int                         `json:"allocation_cooldown_seconds,omitempty"`
	OperationTimeoutSeconds   int                         `json:"operation_timeout_seconds,omitempty"`
	StartupScript             string                      `json:"startup_script,omitempty"`
	Labels                    map[string]string           `json:"labels,omitempty"`
	Instances                 map[string]InstanceOverride `json:"instances,omitempty"`
	Budget                    *BudgetConfig               `json:"budget,omitempty"`

	parsedImage   imageRef
	parsedNetwork networkRef
	parsedSubnet  subnetRef
}

// BudgetConfig configures GCP billingEnabled kill-switch enforcement and local spend caps.
type BudgetConfig struct {
	RequireBillingEnabled *bool              `json:"require_billing_enabled,omitempty"`
	BillingAccountName    string             `json:"billing_account_name,omitempty"`
	BudgetName            string             `json:"budget_name,omitempty"`
	BudgetLimitUSD        float64            `json:"budget_limit_usd,omitempty"`
	MaxSpendUSD           float64            `json:"max_spend_usd,omitempty"`
	MaxBudgetPercent      float64            `json:"max_budget_percent,omitempty"`
	DailySpendLimitUSD    float64            `json:"daily_spend_limit_usd,omitempty"`
	PollIntervalSeconds   int                `json:"poll_interval_seconds,omitempty"`
	LocalLedgerFile       string             `json:"local_ledger_file,omitempty"`
	MachineHourlyRatesUSD map[string]float64 `json:"machine_hourly_rates_usd,omitempty"`
}

type imageRef struct {
	Project  string
	Name     string
	IsFamily bool
}

type networkRef struct {
	Project string
	Name    string
}

type subnetRef struct {
	Project string
	Region  string
	Name    string
}

func decodeProviderConfig(raw json.RawMessage) (ProviderConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg ProviderConfig
	if err := dec.Decode(&cfg); err != nil {
		return ProviderConfig{}, fmt.Errorf("%w: decode gcp provider_config: %v", ErrInvalid, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ProviderConfig{}, fmt.Errorf("%w: gcp provider_config contains trailing JSON data", ErrInvalid)
	}
	return cfg, nil
}

func inferMachineResources(machineType string) (int, int) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(machineType)), "-")
	if len(parts) < 3 {
		return defaultCores, defaultMemoryMB
	}
	vcpus, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil || vcpus <= 0 || vcpus > 256 {
		return defaultCores, defaultMemoryMB
	}
	tier := parts[1]
	switch tier {
	case "highcpu":
		return vcpus, vcpus * 2048
	case "highmem":
		return vcpus, vcpus * 8192
	default:
		return vcpus, vcpus * 4096
	}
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
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		s = "gcp-" + s
		s = strings.TrimRight(s, "-")
	}
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

func sanitizeLabelValue(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		isValid := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if isValid {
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
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

func parseSourceImageRef(cfg *ProviderConfig) (imageRef, string, error) {
	img := strings.TrimSpace(cfg.SourceImage)
	fam := strings.TrimSpace(cfg.SourceImageFamily)
	if (img == "" && fam == "") || (img != "" && fam != "") {
		return imageRef{}, "", fmt.Errorf("%w: exactly one of source_image or source_image_family must be set", ErrInvalid)
	}
	defaultProj := cfg.ImageProject
	if defaultProj == "" {
		defaultProj = cfg.ProjectID
	}
	if img != "" {
		if m := gcpImageFullRegexp.FindStringSubmatch(img); m != nil {
			return imageRef{Project: m[1], Name: m[2]}, img, nil
		}
		if !gcpSimpleNameRegexp.MatchString(img) {
			return imageRef{}, "", fmt.Errorf("%w: source_image %q is invalid", ErrInvalid, img)
		}
		return imageRef{Project: defaultProj, Name: img}, fmt.Sprintf("projects/%s/global/images/%s", defaultProj, img), nil
	}
	if m := gcpFamilyFullRegexp.FindStringSubmatch(fam); m != nil {
		return imageRef{Project: m[1], Name: m[2], IsFamily: true}, fam, nil
	}
	if !gcpSimpleNameRegexp.MatchString(fam) {
		return imageRef{}, "", fmt.Errorf("%w: source_image_family %q is invalid", ErrInvalid, fam)
	}
	return imageRef{Project: defaultProj, Name: fam, IsFamily: true}, fmt.Sprintf("projects/%s/global/images/family/%s", defaultProj, fam), nil
}

func parseNetworkRef(projectID, raw string) (networkRef, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = defaultNetwork
	}
	if m := gcpNetworkFullRegexp.FindStringSubmatch(raw); m != nil {
		return networkRef{Project: m[1], Name: m[2]}, fmt.Sprintf("projects/%s/global/networks/%s", m[1], m[2]), nil
	}
	if !gcpSimpleNameRegexp.MatchString(raw) {
		return networkRef{}, "", fmt.Errorf("%w: network %q is invalid", ErrInvalid, raw)
	}
	return networkRef{Project: projectID, Name: raw}, fmt.Sprintf("projects/%s/global/networks/%s", projectID, raw), nil
}

func parseSubnetRef(projectID, region, raw string) (subnetRef, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return subnetRef{}, "", nil
	}
	if m := gcpSubnetFullRegexp.FindStringSubmatch(raw); m != nil {
		if m[2] != region {
			return subnetRef{}, "", fmt.Errorf("%w: subnetwork region %q does not match region %q", ErrInvalid, m[2], region)
		}
		return subnetRef{Project: m[1], Region: m[2], Name: m[3]}, fmt.Sprintf("projects/%s/regions/%s/subnetworks/%s", m[1], m[2], m[3]), nil
	}
	if !gcpSimpleNameRegexp.MatchString(raw) {
		return subnetRef{}, "", fmt.Errorf("%w: subnetwork %q is invalid", ErrInvalid, raw)
	}
	return subnetRef{Project: projectID, Region: region, Name: raw}, fmt.Sprintf("projects/%s/regions/%s/subnetworks/%s", projectID, region, raw), nil
}

func validateAndNormalizeConfig(cfg *ProviderConfig) error {
	cfg.ProjectID = strings.TrimSpace(cfg.ProjectID)
	if !gcpProjectRegexp.MatchString(cfg.ProjectID) {
		return fmt.Errorf("%w: project_id %q is invalid", ErrInvalid, cfg.ProjectID)
	}
	cfg.Region = strings.ToLower(strings.TrimSpace(cfg.Region))
	if cfg.Region == "" {
		cfg.Region = defaultRegion
	}
	if !gcpRegionRegexp.MatchString(cfg.Region) {
		return fmt.Errorf("%w: region %q is invalid", ErrInvalid, cfg.Region)
	}
	if len(cfg.Zones) == 0 {
		cfg.Zones = []string{cfg.Region + "-a", cfg.Region + "-b", cfg.Region + "-c"}
	}
	seenZones := make(map[string]bool, len(cfg.Zones))
	normalizedZones := make([]string, 0, len(cfg.Zones))
	for _, z := range cfg.Zones {
		zone := strings.ToLower(strings.TrimSpace(z))
		if !gcpZoneRegexp.MatchString(zone) || !strings.HasPrefix(zone, cfg.Region+"-") {
			return fmt.Errorf("%w: zone %q is invalid or outside region %q", ErrInvalid, z, cfg.Region)
		}
		if seenZones[zone] {
			return fmt.Errorf("%w: duplicate zone %q", ErrInvalid, zone)
		}
		seenZones[zone] = true
		normalizedZones = append(normalizedZones, zone)
	}
	cfg.Zones = normalizedZones

	cfg.MachineType = strings.ToLower(strings.TrimSpace(cfg.MachineType))
	if !gcpMachineTypeRegexp.MatchString(cfg.MachineType) {
		return fmt.Errorf("%w: machine_type %q is invalid", ErrInvalid, cfg.MachineType)
	}
	cfg.ProvisioningModel = strings.ToUpper(strings.TrimSpace(cfg.ProvisioningModel))
	if cfg.ProvisioningModel == "" {
		cfg.ProvisioningModel = defaultProvisioningModel
	}
	if cfg.ProvisioningModel != "SPOT" {
		return fmt.Errorf("%w: provisioning_model must be SPOT (got %q)", ErrInvalid, cfg.ProvisioningModel)
	}
	cfg.InstanceTerminationAction = strings.ToUpper(strings.TrimSpace(cfg.InstanceTerminationAction))
	if cfg.InstanceTerminationAction == "" {
		cfg.InstanceTerminationAction = defaultTerminationAction
	}
	if cfg.InstanceTerminationAction != "DELETE" {
		return fmt.Errorf("%w: instance_termination_action must be DELETE (got %q)", ErrInvalid, cfg.InstanceTerminationAction)
	}
	if cfg.MaxRunDurationSeconds == 0 {
		cfg.MaxRunDurationSeconds = defaultMaxRunDurationSeconds
	}
	if cfg.MaxRunDurationSeconds < 300 || cfg.MaxRunDurationSeconds > 14400 {
		return fmt.Errorf("%w: max_run_duration_seconds %d out of range [300,14400]", ErrInvalid, cfg.MaxRunDurationSeconds)
	}
	if cfg.BootDiskSizeGB == 0 {
		cfg.BootDiskSizeGB = defaultBootDiskSizeGB
	}
	if cfg.BootDiskSizeGB < 20 || cfg.BootDiskSizeGB > 2048 {
		return fmt.Errorf("%w: boot_disk_size_gb %d out of range [20,2048]", ErrInvalid, cfg.BootDiskSizeGB)
	}
	cfg.BootDiskType = strings.ToLower(strings.TrimSpace(cfg.BootDiskType))
	if cfg.BootDiskType == "" {
		cfg.BootDiskType = defaultBootDiskType
	}
	if !allowedBootDiskTypes[cfg.BootDiskType] {
		return fmt.Errorf("%w: unsupported boot_disk_type %q", ErrInvalid, cfg.BootDiskType)
	}

	cfg.ImageProject = strings.TrimSpace(cfg.ImageProject)
	if cfg.ImageProject != "" && !gcpProjectRegexp.MatchString(cfg.ImageProject) {
		return fmt.Errorf("%w: image_project %q is invalid", ErrInvalid, cfg.ImageProject)
	}
	imgRef, _, err := parseSourceImageRef(cfg)
	if err != nil {
		return err
	}
	cfg.parsedImage = imgRef

	netRef, netPath, err := parseNetworkRef(cfg.ProjectID, cfg.Network)
	if err != nil {
		return err
	}
	cfg.parsedNetwork = netRef
	cfg.Network = netPath

	subRef, subPath, err := parseSubnetRef(cfg.ProjectID, cfg.Region, cfg.Subnetwork)
	if err != nil {
		return err
	}
	cfg.parsedSubnet = subRef
	cfg.Subnetwork = subPath

	for _, tag := range cfg.NetworkTags {
		if !gcpSimpleNameRegexp.MatchString(strings.TrimSpace(tag)) {
			return fmt.Errorf("%w: invalid network tag %q", ErrInvalid, tag)
		}
	}
	cfg.ServiceAccountEmail = strings.TrimSpace(cfg.ServiceAccountEmail)
	if cfg.ServiceAccountEmail != "" && !gcpEmailRegexp.MatchString(cfg.ServiceAccountEmail) {
		return fmt.Errorf("%w: service_account_email %q is invalid", ErrInvalid, cfg.ServiceAccountEmail)
	}
	for i, scope := range cfg.ServiceAccountScopes {
		trimmed := strings.TrimSpace(scope)
		if trimmed == "" {
			return fmt.Errorf("%w: service_account_scopes must not contain empty values", ErrInvalid)
		}
		if strings.EqualFold(trimmed, disallowedCloudPlatformScope) || strings.EqualFold(trimmed, "cloud-platform") {
			return fmt.Errorf("%w: unrestricted cloud-platform scope is forbidden on ephemeral runner VMs", ErrInvalid)
		}
		cfg.ServiceAccountScopes[i] = trimmed
	}
	if cfg.ServiceAccountEmail != "" && len(cfg.ServiceAccountScopes) == 0 {
		cfg.ServiceAccountScopes = []string{defaultRunnerSAScope}
	}
	cfg.CredentialsFile = strings.TrimSpace(cfg.CredentialsFile)
	if cfg.CredentialsFile != "" && !filepath.IsAbs(cfg.CredentialsFile) {
		return fmt.Errorf("%w: credentials_file must be an absolute path", ErrInvalid)
	}

	cfg.GuestOS = strings.ToLower(strings.TrimSpace(cfg.GuestOS))
	if !scaleset.ValidGuestOS(cfg.GuestOS) {
		return fmt.Errorf("%w: guest_os must be linux or windows", ErrInvalid)
	}
	allowedOS, err := scaleset.NormalizeAllowedGuestOS(cfg.AllowedGuestOS)
	if err != nil {
		return fmt.Errorf("%w: gcp %v", ErrInvalid, err)
	}
	cfg.AllowedGuestOS = allowedOS
	if !scaleset.GuestOSAllowed(cfg.GuestOS, cfg.AllowedGuestOS) {
		return fmt.Errorf("%w: gcp guest_os %q is not allowed by allowed_guest_os %v", ErrInvalid, cfg.GuestOS, cfg.AllowedGuestOS)
	}
	cfg.UserName = strings.TrimSpace(cfg.UserName)
	if !scaleset.ValidUserName(cfg.UserName) {
		return fmt.Errorf("%w: user_name %q is invalid", ErrInvalid, cfg.UserName)
	}
	if cfg.GuestOS == "windows" && len(cfg.UserName) > 20 {
		return fmt.Errorf("%w: Windows user_name %q exceeds 20 characters", ErrInvalid, cfg.UserName)
	}
	if cfg.TemplateName == "" {
		cfg.TemplateName = sanitizeVMName(imgRef.Name)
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

	inferredCores, inferredMem := inferMachineResources(cfg.MachineType)
	if cfg.Cores == 0 {
		cfg.Cores = inferredCores
	}
	if cfg.Cores < 1 || cfg.Cores > 256 {
		return fmt.Errorf("%w: cores %d out of range [1,256]", ErrInvalid, cfg.Cores)
	}
	if cfg.MemoryMB == 0 {
		cfg.MemoryMB = inferredMem
	}
	if cfg.MemoryMB < 512 || cfg.MemoryMB > 1048576 {
		return fmt.Errorf("%w: memory_mb %d out of range [512,1048576]", ErrInvalid, cfg.MemoryMB)
	}
	if cfg.SSHPort == 0 {
		cfg.SSHPort = defaultSSHPort
	}
	if cfg.SSHPort < 1 || cfg.SSHPort > 65535 {
		return fmt.Errorf("%w: ssh_port %d out of range [1,65535]", ErrInvalid, cfg.SSHPort)
	}
	if cfg.CooldownSeconds == 0 {
		cfg.CooldownSeconds = defaultCooldownSeconds
	}
	if cfg.CooldownSeconds < 0 || cfg.CooldownSeconds > 3600 {
		return fmt.Errorf("%w: cooldown_seconds %d out of range [0,3600]", ErrInvalid, cfg.CooldownSeconds)
	}
	if cfg.AllocationCooldownSeconds == 0 {
		cfg.AllocationCooldownSeconds = defaultAllocationCooldownSeconds
	}
	if cfg.AllocationCooldownSeconds < 0 || cfg.AllocationCooldownSeconds > 3600 {
		return fmt.Errorf("%w: allocation_cooldown_seconds %d out of range [0,3600]", ErrInvalid, cfg.AllocationCooldownSeconds)
	}
	if cfg.OperationTimeoutSeconds == 0 {
		cfg.OperationTimeoutSeconds = defaultOpTimeoutSeconds
	}
	if cfg.OperationTimeoutSeconds < 30 || cfg.OperationTimeoutSeconds > 3600 {
		return fmt.Errorf("%w: operation_timeout_seconds %d out of range [30,3600]", ErrInvalid, cfg.OperationTimeoutSeconds)
	}
	if cfg.AssignExternalIP == nil {
		v := true
		cfg.AssignExternalIP = &v
	}
	for k, v := range cfg.Labels {
		if !gcpLabelKeyRegexp.MatchString(k) || !gcpLabelValRegexp.MatchString(v) {
			return fmt.Errorf("%w: invalid GCE label %q=%q", ErrInvalid, k, v)
		}
	}

	if err := normalizeSlotsAndCaps(cfg); err != nil {
		return err
	}
	return validateBudgetConfig(cfg.Budget)
}

func normalizeSlotsAndCaps(cfg *ProviderConfig) error {
	if cfg.MaxConcurrentVMs < 0 {
		return fmt.Errorf("%w: max_concurrent_vms must be >= 0", ErrInvalid)
	}
	if cfg.MaxTotalVCPUs < 0 {
		return fmt.Errorf("%w: max_total_vcpus must be >= 0", ErrInvalid)
	}
	if cfg.AutoSlots {
		if len(cfg.AllowedSlots) > 0 {
			return fmt.Errorf("%w: auto_slots cannot be combined with allowed_slots", ErrInvalid)
		}
		if cfg.MaxConcurrentVMs <= 0 {
			return fmt.Errorf("%w: auto_slots requires max_concurrent_vms > 0", ErrInvalid)
		}
		prefix := strings.TrimSpace(cfg.SlotPrefix)
		if prefix == "" {
			prefix = defaultSlotPrefix
		}
		slots := make([]string, 0, cfg.MaxConcurrentVMs)
		for i := 1; i <= cfg.MaxConcurrentVMs; i++ {
			slots = append(slots, fmt.Sprintf("%s%d", prefix, i))
		}
		cfg.AllowedSlots = slots
	}
	if len(cfg.AllowedSlots) == 0 {
		return fmt.Errorf("%w: allowed_slots must not be empty", ErrInvalid)
	}
	if cfg.MaxConcurrentVMs == 0 {
		cfg.MaxConcurrentVMs = len(cfg.AllowedSlots)
	}
	if cfg.MaxTotalVCPUs == 0 {
		cfg.MaxTotalVCPUs = cfg.MaxConcurrentVMs * cfg.Cores
	}
	return nil
}

func validateBudgetConfig(b *BudgetConfig) error {
	if b == nil {
		return nil
	}
	if b.RequireBillingEnabled == nil {
		v := true
		b.RequireBillingEnabled = &v
	}
	b.BillingAccountName = strings.TrimSpace(b.BillingAccountName)
	if b.BillingAccountName != "" && !billingAccountRegexp.MatchString(b.BillingAccountName) {
		return fmt.Errorf("%w: budget.billing_account_name %q must match billingAccounts/<id>", ErrInvalid, b.BillingAccountName)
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
			return fmt.Errorf("%w: %s must be finite and >= 0", ErrInvalid, name)
		}
	}
	if b.MaxBudgetPercent > 100 {
		return fmt.Errorf("%w: budget.max_budget_percent %.2f must be <= 100", ErrInvalid, b.MaxBudgetPercent)
	}
	if b.MaxBudgetPercent > 0 && b.BudgetLimitUSD == 0 {
		return fmt.Errorf("%w: budget.max_budget_percent requires budget_limit_usd", ErrInvalid)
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
	for mt, rate := range b.MachineHourlyRatesUSD {
		if strings.TrimSpace(mt) == "" {
			return fmt.Errorf("%w: budget.machine_hourly_rates_usd contains empty machine type", ErrInvalid)
		}
		if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
			return fmt.Errorf("%w: budget.machine_hourly_rates_usd[%q] must be finite and >= 0", ErrInvalid, mt)
		}
	}
	return nil
}

func deriveTemplateID(ref imageRef) string {
	kind := "img"
	if ref.IsFamily {
		kind = "fam"
	}
	candidate := fmt.Sprintf("gcp-%s-%s", kind, ref.Name)
	if scaleset.ValidInstanceID(candidate) {
		return candidate
	}
	sum := sha256.Sum256([]byte(ref.Project + "/" + ref.Name))
	return "gcp-img-" + hex.EncodeToString(sum[:8])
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
	if !scaleset.ValidUserName(user) {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid guest user %q for slot %q", ErrInvalid, user, slot)
	}
	cores, mem := cfg.Cores, cfg.MemoryMB
	if ov.Cores != 0 {
		cores = ov.Cores
	}
	if ov.MemoryMB != 0 {
		mem = ov.MemoryMB
	}
	if cores < 1 || cores > 256 || mem < 512 || mem > 1048576 {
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
	templateID := deriveTemplateID(cfg.parsedImage)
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

	netName := cfg.parsedNetwork.Name
	if netName == "" {
		netName = defaultNetwork
	}
	return labsupply.ResolvedTopology{
		Provider:       providerName,
		GuestOS:        cfg.GuestOS,
		Location:       cfg.Region,
		Scope:          cfg.ProjectID,
		Storage:        cfg.BootDiskType,
		Network:        netName,
		TemplateID:     templateID,
		TemplateName:   cfg.TemplateName,
		InstanceIDs:    ids,
		Profiles:       profiles,
		Labels:         maps.Clone(cfg.Labels),
		ProviderParsed: &cfg,
	}, nil
}

func (c ProviderConfig) machineTypeResource(zone string) string {
	return fmt.Sprintf("zones/%s/machineTypes/%s", zone, c.MachineType)
}

func (c ProviderConfig) bootDiskTypeResource(zone string) string {
	return fmt.Sprintf("zones/%s/diskTypes/%s", zone, c.BootDiskType)
}

func (c ProviderConfig) assignExternalIPBool() bool {
	return c.AssignExternalIP == nil || *c.AssignExternalIP
}

func (c ProviderConfig) requireBillingEnabledBool() bool {
	return c.Budget == nil || c.Budget.RequireBillingEnabled == nil || *c.Budget.RequireBillingEnabled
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
