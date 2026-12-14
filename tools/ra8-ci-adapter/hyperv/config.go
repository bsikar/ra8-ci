// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// HostRole classifies the operational policy of a Windows Hyper-V host.
type HostRole string

// TransportKind selects how the driver communicates with a Hyper-V host.
type TransportKind string

const (
	providerName               = "hyperv"
	defaultNamePrefix          = "ra8-hv-"
	defaultPoolName            = "hyperv-pool"
	defaultCores               = 4
	defaultMemoryMB            = 8192
	defaultGuestSSHPort        = 22
	defaultHostSSHPort         = 22
	defaultVMGeneration        = 2
	defaultSecureBootTemplate  = "Off"
	defaultCooldownSeconds     = 60
	defaultOpTimeoutSeconds    = 300
	defaultOrphanMaxAgeSeconds = 1800
	defaultMinFreeDiskGB       = 20

	// RoleWindowsServer identifies a dedicated Windows Server Hyper-V host.
	RoleWindowsServer HostRole = "windows_server"
	// RoleDesktopPro identifies a consumer Windows Pro desktop Hyper-V host
	// subject to interactive gaming and Apollo/Moonlight drain preemption.
	RoleDesktopPro HostRole = "desktop_pro"
	// RolePeer identifies an untrusted community/peer contributor host that
	// must communicate exclusively over an outbound pull-agent transport.
	RolePeer HostRole = "peer"

	// TransportSSH runs encoded PowerShell over trusted OpenSSH.
	TransportSSH TransportKind = "ssh"
	// TransportPullAgent delegates VM actions to an outbound pull-agent broker.
	TransportPullAgent TransportKind = "pull_agent"

	defaultPriorityServer  = 10
	defaultPriorityDesktop = 50
	defaultPriorityPeer    = 100
)

var (
	sha256HexRegexp    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostNameRegexp     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sshHostRegexp      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$`)
	sshUserRegexp      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,63}$`)
	vswitchRegexp      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,127}$`)
	processNameRegexp  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,127}$`)
	windowsPathRegexp  = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9 ._()\\-]{1,240}$`)
	validSecureBootTpl = map[string]bool{
		"Off":                               true,
		"MicrosoftWindows":                  true,
		"MicrosoftUEFICertificateAuthority": true,
		"OpenSourceShieldedVM":              true,
	}
)

// HostConfig defines one Windows Hyper-V host in the multi-host runner pool.
type HostConfig struct {
	Name               string   `json:"name"`
	Role               string   `json:"role"`
	Transport          string   `json:"transport,omitempty"`
	SSHHost            string   `json:"ssh_host,omitempty"`
	SSHPort            int      `json:"ssh_port,omitempty"`
	SSHUser            string   `json:"ssh_user,omitempty"`
	SSHIdentityFile    string   `json:"ssh_identity_file,omitempty"`
	SSHKnownHostsFile  string   `json:"ssh_known_hosts_file,omitempty"`
	SSHTunnel          bool     `json:"ssh_tunnel,omitempty"`
	AgentEndpoint      string   `json:"agent_endpoint,omitempty"`
	AgentTokenFile     string   `json:"agent_token_file,omitempty"`
	VSwitch            string   `json:"vswitch"`
	TemplatePath       string   `json:"template_path"`
	TemplateSHA256     string   `json:"template_sha256,omitempty"`
	VHDDir             string   `json:"vhd_dir"`
	VMDir              string   `json:"vm_dir,omitempty"`
	SeedDir            string   `json:"seed_dir,omitempty"`
	MaxVCPUs           int      `json:"max_vcpus"`
	MaxMemoryMB        int      `json:"max_memory_mb"`
	MaxDiskGB          int      `json:"max_disk_gb,omitempty"`
	MaxConcurrentVMs   int      `json:"max_concurrent_vms"`
	Priority           int      `json:"priority,omitempty"`
	DrainCheckScript   string   `json:"drain_check_script,omitempty"`
	SandboxScript      string   `json:"sandbox_script,omitempty"`
	DrainProcesses     []string `json:"drain_processes,omitempty"`
	AllowedGuestOS     []string `json:"allowed_guest_os,omitempty"`
	AllowPrivilegedHIL bool     `json:"allow_privileged_hil,omitempty"`
	Disabled           bool     `json:"disabled,omitempty"`
}

// InstanceOverride lets operators override per-slot naming, user, or sizing.
type InstanceOverride struct {
	Name       string `json:"name,omitempty"`
	RunnerName string `json:"runner_name,omitempty"`
	UserName   string `json:"user_name,omitempty"`
	Cores      int    `json:"cores,omitempty"`
	MemoryMB   int    `json:"memory_mb,omitempty"`
}

// ProviderConfig is the validated provider_config schema for the "hyperv" driver.
type ProviderConfig struct {
	PoolName                string                      `json:"pool_name,omitempty"`
	GuestOS                 string                      `json:"guest_os"`
	AllowedGuestOS          []string                    `json:"allowed_guest_os,omitempty"`
	TemplateName            string                      `json:"template_name"`
	TemplateSHA256          string                      `json:"template_sha256"`
	TemplateSourceURL       string                      `json:"template_source_url,omitempty"`
	UserName                string                      `json:"user_name"`
	Cores                   int                         `json:"cores,omitempty"`
	MemoryMB                int                         `json:"memory_mb,omitempty"`
	GuestSSHPort            int                         `json:"guest_ssh_port,omitempty"`
	VMGeneration            int                         `json:"vm_generation,omitempty"`
	SecureBootTemplate      string                      `json:"secure_boot_template,omitempty"`
	NamePrefix              string                      `json:"name_prefix,omitempty"`
	ScaleSet                string                      `json:"scale_set,omitempty"`
	MaxConcurrentVMs        int                         `json:"max_concurrent_vms,omitempty"`
	MaxTotalVCPUs           int                         `json:"max_total_vcpus,omitempty"`
	AllowedSlots            []string                    `json:"allowed_slots,omitempty"`
	AutoSlots               bool                        `json:"auto_slots,omitempty"`
	SlotPrefix              string                      `json:"slot_prefix,omitempty"`
	CooldownSeconds         int                         `json:"cooldown_seconds,omitempty"`
	OperationTimeoutSeconds int                         `json:"operation_timeout_seconds,omitempty"`
	OrphanMaxAgeSeconds     int                         `json:"orphan_max_age_seconds,omitempty"`
	TrustedOnly             bool                        `json:"trusted_only,omitempty"`
	Hosts                   []HostConfig                `json:"hosts"`
	Labels                  map[string]string           `json:"labels,omitempty"`
	Instances               map[string]InstanceOverride `json:"instances,omitempty"`
}

func decodeProviderConfig(raw json.RawMessage) (ProviderConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg ProviderConfig
	if err := dec.Decode(&cfg); err != nil {
		return ProviderConfig{}, fmt.Errorf("%w: decode hyperv provider_config: %v", ErrInvalid, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ProviderConfig{}, fmt.Errorf("%w: hyperv provider_config contains trailing JSON data", ErrInvalid)
	}
	return cfg, nil
}

func validateWindowsPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if !windowsPathRegexp.MatchString(trimmed) {
		return false
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, `\\`) {
		return false
	}
	return true
}

func windowsParentDir(p string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(p), `\`)
	idx := strings.LastIndex(trimmed, `\`)
	if idx <= 2 {
		return trimmed
	}
	return trimmed[:idx]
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
		s = "hyperv-runner"
	}
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

func deriveTemplateID(templateName, templateSHA string) string {
	candidate := templateName + "/" + templateSHA[:12]
	if scaleset.ValidInstanceID(candidate) {
		return candidate
	}
	sum := sha256.Sum256([]byte(templateName + ":" + templateSHA))
	return "hv-tpl-" + hex.EncodeToString(sum[:8])
}

func validateAndNormalizeConfig(cfg *ProviderConfig) error {
	cfg.PoolName = strings.TrimSpace(cfg.PoolName)
	if cfg.PoolName == "" {
		cfg.PoolName = defaultPoolName
	}
	if !scaleset.ValidResourcePart(cfg.PoolName) {
		return fmt.Errorf("%w: pool_name %q is invalid", ErrInvalid, cfg.PoolName)
	}

	cfg.GuestOS = strings.ToLower(strings.TrimSpace(cfg.GuestOS))
	if !scaleset.ValidGuestOS(cfg.GuestOS) {
		return fmt.Errorf("%w: guest_os must be linux or windows", ErrInvalid)
	}
	allowedOS, err := scaleset.NormalizeAllowedGuestOS(cfg.AllowedGuestOS)
	if err != nil {
		return fmt.Errorf("%w: hyperv %v", ErrInvalid, err)
	}
	cfg.AllowedGuestOS = allowedOS
	if !scaleset.GuestOSAllowed(cfg.GuestOS, cfg.AllowedGuestOS) {
		return fmt.Errorf("%w: hyperv guest_os %q is not allowed by allowed_guest_os %v", ErrInvalid, cfg.GuestOS, cfg.AllowedGuestOS)
	}

	cfg.TemplateName = strings.TrimSpace(cfg.TemplateName)
	if !scaleset.ValidVMName(cfg.TemplateName) {
		return fmt.Errorf("%w: template_name %q is invalid", ErrInvalid, cfg.TemplateName)
	}

	cfg.TemplateSHA256 = strings.ToLower(strings.TrimSpace(cfg.TemplateSHA256))
	if !sha256HexRegexp.MatchString(cfg.TemplateSHA256) {
		return fmt.Errorf("%w: template_sha256 must be a 64-character hex SHA-256 digest", ErrInvalid)
	}

	cfg.TemplateSourceURL = strings.TrimSpace(cfg.TemplateSourceURL)
	if cfg.TemplateSourceURL != "" {
		u, err := url.Parse(cfg.TemplateSourceURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("%w: template_source_url %q must be a valid http(s) URL", ErrInvalid, cfg.TemplateSourceURL)
		}
	}

	cfg.UserName = strings.TrimSpace(cfg.UserName)
	if !scaleset.ValidUserName(cfg.UserName) {
		return fmt.Errorf("%w: user_name %q is invalid", ErrInvalid, cfg.UserName)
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
		return fmt.Errorf("%w: memory_mb %d out of range [512,1048576]", ErrInvalid, cfg.MemoryMB)
	}

	if cfg.GuestSSHPort == 0 {
		cfg.GuestSSHPort = defaultGuestSSHPort
	}
	if cfg.GuestSSHPort < 1 || cfg.GuestSSHPort > 65535 {
		return fmt.Errorf("%w: guest_ssh_port %d out of range [1,65535]", ErrInvalid, cfg.GuestSSHPort)
	}

	if cfg.VMGeneration == 0 {
		cfg.VMGeneration = defaultVMGeneration
	}
	if cfg.VMGeneration != 1 && cfg.VMGeneration != 2 {
		return fmt.Errorf("%w: vm_generation %d must be 1 or 2", ErrInvalid, cfg.VMGeneration)
	}

	cfg.SecureBootTemplate = strings.TrimSpace(cfg.SecureBootTemplate)
	if cfg.SecureBootTemplate == "" {
		cfg.SecureBootTemplate = defaultSecureBootTemplate
	}
	if !validSecureBootTpl[cfg.SecureBootTemplate] {
		return fmt.Errorf("%w: unsupported secure_boot_template %q", ErrInvalid, cfg.SecureBootTemplate)
	}

	if cfg.NamePrefix == "" {
		cfg.NamePrefix = defaultNamePrefix
	}
	if !scaleset.ValidVMName(strings.TrimRight(cfg.NamePrefix, "-") + "0") {
		return fmt.Errorf("%w: name_prefix %q cannot form valid VM names", ErrInvalid, cfg.NamePrefix)
	}

	if cfg.CooldownSeconds == 0 {
		cfg.CooldownSeconds = defaultCooldownSeconds
	}
	if cfg.CooldownSeconds < 0 || cfg.CooldownSeconds > 3600 {
		return fmt.Errorf("%w: cooldown_seconds %d out of range [0,3600]", ErrInvalid, cfg.CooldownSeconds)
	}

	if cfg.OperationTimeoutSeconds == 0 {
		cfg.OperationTimeoutSeconds = defaultOpTimeoutSeconds
	}
	if cfg.OperationTimeoutSeconds < 30 || cfg.OperationTimeoutSeconds > 3600 {
		return fmt.Errorf("%w: operation_timeout_seconds %d out of range [30,3600]", ErrInvalid, cfg.OperationTimeoutSeconds)
	}

	if cfg.OrphanMaxAgeSeconds == 0 {
		cfg.OrphanMaxAgeSeconds = defaultOrphanMaxAgeSeconds
	}
	if cfg.OrphanMaxAgeSeconds < 60 || cfg.OrphanMaxAgeSeconds > 86400 {
		return fmt.Errorf("%w: orphan_max_age_seconds %d out of range [60,86400]", ErrInvalid, cfg.OrphanMaxAgeSeconds)
	}

	if err := validateHosts(cfg); err != nil {
		return err
	}

	if cfg.MaxConcurrentVMs < 0 {
		return fmt.Errorf("%w: max_concurrent_vms must be >= 0", ErrInvalid)
	}
	cfg.SlotPrefix = strings.TrimSpace(cfg.SlotPrefix)
	autoDerive := (cfg.AutoSlots || cfg.SlotPrefix != "") && cfg.MaxConcurrentVMs > 0
	if autoDerive && len(cfg.AllowedSlots) == 0 {
		prefix := cfg.SlotPrefix
		if prefix == "" {
			prefix = "hv-"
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
	if cfg.MaxTotalVCPUs < 0 {
		return fmt.Errorf("%w: max_total_vcpus must be >= 0", ErrInvalid)
	}
	if cfg.MaxTotalVCPUs == 0 {
		cfg.MaxTotalVCPUs = cfg.MaxConcurrentVMs * cfg.Cores
	}
	return nil
}

func validateHosts(cfg *ProviderConfig) error {
	if len(cfg.Hosts) == 0 {
		return fmt.Errorf("%w: at least one Hyper-V host is required", ErrInvalid)
	}
	seen := make(map[string]bool, len(cfg.Hosts))
	enabledCount := 0
	for i := range cfg.Hosts {
		h := &cfg.Hosts[i]
		if err := validateAndNormalizeHost(cfg, h); err != nil {
			return err
		}
		lowerName := strings.ToLower(h.Name)
		if seen[lowerName] {
			return fmt.Errorf("%w: duplicate host name %q", ErrInvalid, h.Name)
		}
		seen[lowerName] = true
		if !h.Disabled {
			enabledCount++
		}
	}
	if enabledCount == 0 {
		return fmt.Errorf("%w: at least one enabled Hyper-V host is required", ErrInvalid)
	}
	return nil
}

func validateAndNormalizeHost(cfg *ProviderConfig, h *HostConfig) error {
	h.Name = strings.TrimSpace(h.Name)
	if !hostNameRegexp.MatchString(h.Name) {
		return fmt.Errorf("%w: invalid host name %q", ErrInvalid, h.Name)
	}
	h.Role = strings.ToLower(strings.TrimSpace(h.Role))
	switch HostRole(h.Role) {
	case RoleWindowsServer, RoleDesktopPro, RolePeer:
	default:
		return fmt.Errorf("%w: host %q has invalid role %q (want windows_server, desktop_pro, or peer)", ErrInvalid, h.Name, h.Role)
	}
	if cfg.TrustedOnly && HostRole(h.Role) == RolePeer {
		return fmt.Errorf("%w: host %q has role peer, which is prohibited when trusted_only is true", ErrInvalid, h.Name)
	}
	if HostRole(h.Role) == RolePeer && h.AllowPrivilegedHIL {
		return fmt.Errorf("%w: peer host %q cannot set allow_privileged_hil=true", ErrInvalid, h.Name)
	}

	h.Transport = strings.ToLower(strings.TrimSpace(h.Transport))
	if h.Transport == "" {
		if HostRole(h.Role) == RolePeer {
			h.Transport = string(TransportPullAgent)
		} else {
			h.Transport = string(TransportSSH)
		}
	}
	switch TransportKind(h.Transport) {
	case TransportSSH:
		if HostRole(h.Role) == RolePeer {
			return fmt.Errorf("%w: peer host %q must use pull_agent transport, never ssh", ErrInvalid, h.Name)
		}
		if err := validateSSHHostFields(h); err != nil {
			return err
		}
	case TransportPullAgent:
		if err := validatePullAgentHostFields(h); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: host %q has unsupported transport %q", ErrInvalid, h.Name, h.Transport)
	}

	h.VSwitch = strings.TrimSpace(h.VSwitch)
	if !vswitchRegexp.MatchString(h.VSwitch) {
		return fmt.Errorf("%w: host %q has invalid vswitch %q", ErrInvalid, h.Name, h.VSwitch)
	}
	h.TemplatePath = strings.TrimSpace(h.TemplatePath)
	if !validateWindowsPath(h.TemplatePath) || !strings.HasSuffix(strings.ToLower(h.TemplatePath), ".vhdx") {
		return fmt.Errorf("%w: host %q template_path %q must be a safe Windows .vhdx path", ErrInvalid, h.Name, h.TemplatePath)
	}
	h.TemplateSHA256 = strings.ToLower(strings.TrimSpace(h.TemplateSHA256))
	if h.TemplateSHA256 != "" && !sha256HexRegexp.MatchString(h.TemplateSHA256) {
		return fmt.Errorf("%w: host %q template_sha256 must be a 64-character hex SHA-256 digest", ErrInvalid, h.Name)
	}

	h.VHDDir = strings.TrimRight(strings.TrimSpace(h.VHDDir), `\`)
	if !validateWindowsPath(h.VHDDir) {
		return fmt.Errorf("%w: host %q vhd_dir %q must be a safe Windows path", ErrInvalid, h.Name, h.VHDDir)
	}
	h.VMDir = strings.TrimRight(strings.TrimSpace(h.VMDir), `\`)
	if h.VMDir == "" {
		h.VMDir = windowsParentDir(h.VHDDir) + `\VMs`
	}
	if !validateWindowsPath(h.VMDir) {
		return fmt.Errorf("%w: host %q vm_dir %q must be a safe Windows path", ErrInvalid, h.Name, h.VMDir)
	}
	h.SeedDir = strings.TrimRight(strings.TrimSpace(h.SeedDir), `\`)
	if h.SeedDir == "" {
		h.SeedDir = h.VHDDir + `\seeds`
	}
	if !validateWindowsPath(h.SeedDir) {
		return fmt.Errorf("%w: host %q seed_dir %q must be a safe Windows path", ErrInvalid, h.Name, h.SeedDir)
	}

	if h.MaxVCPUs < 1 || h.MaxVCPUs > 512 {
		return fmt.Errorf("%w: host %q max_vcpus %d out of range [1,512]", ErrInvalid, h.Name, h.MaxVCPUs)
	}
	if h.MaxMemoryMB < 512 || h.MaxMemoryMB > 4194304 {
		return fmt.Errorf("%w: host %q max_memory_mb %d out of range", ErrInvalid, h.Name, h.MaxMemoryMB)
	}
	if h.MaxDiskGB == 0 {
		h.MaxDiskGB = defaultMinFreeDiskGB
	}
	if h.MaxDiskGB < 5 || h.MaxDiskGB > 1048576 {
		return fmt.Errorf("%w: host %q max_disk_gb %d out of range", ErrInvalid, h.Name, h.MaxDiskGB)
	}
	if h.MaxConcurrentVMs < 1 || h.MaxConcurrentVMs > 128 {
		return fmt.Errorf("%w: host %q max_concurrent_vms %d out of range [1,128]", ErrInvalid, h.Name, h.MaxConcurrentVMs)
	}

	if h.Priority == 0 {
		switch HostRole(h.Role) {
		case RoleWindowsServer:
			h.Priority = defaultPriorityServer
		case RoleDesktopPro:
			h.Priority = defaultPriorityDesktop
		case RolePeer:
			h.Priority = defaultPriorityPeer
		}
	}
	if h.Priority < 1 || h.Priority > 1000 {
		return fmt.Errorf("%w: host %q priority %d out of range [1,1000]", ErrInvalid, h.Name, h.Priority)
	}

	h.SandboxScript = strings.TrimSpace(h.SandboxScript)
	if h.SandboxScript != "" && (!validateWindowsPath(h.SandboxScript) || !strings.HasSuffix(strings.ToLower(h.SandboxScript), ".ps1")) {
		return fmt.Errorf("%w: host %q sandbox_script %q must be a safe Windows .ps1 path", ErrInvalid, h.Name, h.SandboxScript)
	}
	hostAllowedOS, err := scaleset.NormalizeAllowedGuestOS(h.AllowedGuestOS)
	if err != nil {
		return fmt.Errorf("%w: host %q %v", ErrInvalid, h.Name, err)
	}
	h.AllowedGuestOS = hostAllowedOS
	if !scaleset.GuestOSAllowed(cfg.GuestOS, h.AllowedGuestOS) {
		return fmt.Errorf("%w: host %q does not allow guest_os %q (allowed_guest_os=%v)", ErrInvalid, h.Name, cfg.GuestOS, h.AllowedGuestOS)
	}

	h.DrainCheckScript = strings.TrimSpace(h.DrainCheckScript)
	if h.DrainCheckScript != "" && (!validateWindowsPath(h.DrainCheckScript) || !strings.HasSuffix(strings.ToLower(h.DrainCheckScript), ".ps1")) {
		return fmt.Errorf("%w: host %q drain_check_script %q must be a safe Windows .ps1 path", ErrInvalid, h.Name, h.DrainCheckScript)
	}
	for i, proc := range h.DrainProcesses {
		p := strings.TrimSpace(proc)
		if !processNameRegexp.MatchString(p) {
			return fmt.Errorf("%w: host %q drain_processes[%d] %q is invalid", ErrInvalid, h.Name, i, proc)
		}
		h.DrainProcesses[i] = p
	}
	return nil
}

func validateSSHHostFields(h *HostConfig) error {
	h.SSHHost = strings.TrimSpace(h.SSHHost)
	if !sshHostRegexp.MatchString(h.SSHHost) {
		return fmt.Errorf("%w: host %q ssh_host %q is invalid", ErrInvalid, h.Name, h.SSHHost)
	}
	if h.SSHPort == 0 {
		h.SSHPort = defaultHostSSHPort
	}
	if h.SSHPort < 1 || h.SSHPort > 65535 {
		return fmt.Errorf("%w: host %q ssh_port %d out of range [1,65535]", ErrInvalid, h.Name, h.SSHPort)
	}
	h.SSHUser = strings.TrimSpace(h.SSHUser)
	if !sshUserRegexp.MatchString(h.SSHUser) {
		return fmt.Errorf("%w: host %q ssh_user %q is invalid", ErrInvalid, h.Name, h.SSHUser)
	}
	h.SSHIdentityFile = strings.TrimSpace(h.SSHIdentityFile)
	if h.SSHIdentityFile != "" && !filepath.IsAbs(h.SSHIdentityFile) {
		return fmt.Errorf("%w: host %q ssh_identity_file must be an absolute path", ErrInvalid, h.Name)
	}
	h.SSHKnownHostsFile = strings.TrimSpace(h.SSHKnownHostsFile)
	if h.SSHKnownHostsFile != "" && !filepath.IsAbs(h.SSHKnownHostsFile) {
		return fmt.Errorf("%w: host %q ssh_known_hosts_file must be an absolute path", ErrInvalid, h.Name)
	}
	return nil
}

func validatePullAgentHostFields(h *HostConfig) error {
	h.AgentEndpoint = strings.TrimSpace(h.AgentEndpoint)
	if h.AgentEndpoint != "" {
		u, err := url.Parse(h.AgentEndpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("%w: host %q agent_endpoint %q must be an https URL", ErrInvalid, h.Name, h.AgentEndpoint)
		}
	}
	h.AgentTokenFile = strings.TrimSpace(h.AgentTokenFile)
	if h.AgentTokenFile != "" && !filepath.IsAbs(h.AgentTokenFile) {
		return fmt.Errorf("%w: host %q agent_token_file must be an absolute path", ErrInvalid, h.Name)
	}
	if h.SSHTunnel {
		return fmt.Errorf("%w: host %q cannot set ssh_tunnel with pull_agent transport", ErrInvalid, h.Name)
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

	templateID := deriveTemplateID(cfg.TemplateName, cfg.TemplateSHA256)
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

	scope := cfg.PoolName
	if cfg.ScaleSet != "" && scaleset.ValidResourcePart(cfg.ScaleSet) {
		scope = cfg.ScaleSet
	}
	return labsupply.ResolvedTopology{
		Provider:       providerName,
		GuestOS:        cfg.GuestOS,
		Location:       cfg.PoolName,
		Scope:          scope,
		Storage:        "differencing-vhdx",
		Network:        "hyperv-vswitch",
		TemplateID:     templateID,
		TemplateName:   cfg.TemplateName,
		InstanceIDs:    ids,
		Profiles:       profiles,
		Labels:         maps.Clone(cfg.Labels),
		ProviderParsed: &cfg,
	}, nil
}

func (c ProviderConfig) cooldownDuration() time.Duration {
	return time.Duration(c.CooldownSeconds) * time.Second
}

func (c ProviderConfig) operationTimeout() time.Duration {
	return time.Duration(c.OperationTimeoutSeconds) * time.Second
}

func (c ProviderConfig) orphanMaxAge() time.Duration {
	return time.Duration(c.OrphanMaxAgeSeconds) * time.Second
}

func (c ProviderConfig) expectedTemplateSHA256(host HostConfig) string {
	if host.TemplateSHA256 != "" {
		return host.TemplateSHA256
	}
	return c.TemplateSHA256
}

func (c ProviderConfig) templateConfigDigest() string {
	return shortHexDigest(
		c.TemplateName,
		c.TemplateSHA256,
		c.GuestOS,
		fmt.Sprintf("%d", c.VMGeneration),
		c.SecureBootTemplate,
	)
}
