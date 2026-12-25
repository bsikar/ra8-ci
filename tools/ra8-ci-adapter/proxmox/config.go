// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"strconv"
	"strings"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const (
	defaultCores    = 4
	defaultMemoryMB = 8192
)

// InstanceOverride allows operator config to customize individual disposable
// VM slots without hardcoding exceptions in Go.
type InstanceOverride struct {
	Name        string `json:"name,omitempty"`
	RunnerName  string `json:"runner_name,omitempty"`
	IPv4Address string `json:"ipv4_address,omitempty"`
	UserName    string `json:"user_name,omitempty"`
	Cores       int    `json:"cores,omitempty"`
	MemoryMB    int    `json:"memory_mb,omitempty"`
}

// ProviderConfig is the operator-supplied JSON block under "provider_config"
// when "provider" is "proxmox".
type ProviderConfig struct {
	Node             string                      `json:"node"`
	Pool             string                      `json:"pool"`
	Storage          string                      `json:"storage"`
	Bridge           string                      `json:"bridge"`
	TemplateVMID     int                         `json:"template_vmid"`
	TemplateName     string                      `json:"template_name"`
	AllowedVMIDs     []int                       `json:"allowed_vmids"`
	ExcludedVMIDs    []int                       `json:"excluded_vmids,omitempty"`
	VMNamePrefix     string                      `json:"vm_name_prefix"`
	IPv4Subnet       string                      `json:"ipv4_subnet"`
	IPv4Gateway      string                      `json:"ipv4_gateway"`
	IPv4HostOffset   int                         `json:"ipv4_host_offset"`
	GuestOS          string                      `json:"guest_os,omitempty"`
	AllowedGuestOS   []string                    `json:"allowed_guest_os,omitempty"`
	UserName         string                      `json:"user_name"`
	Cores            int                         `json:"cores,omitempty"`
	MemoryMB         int                         `json:"memory_mb,omitempty"`
	MaxConcurrentVMs int                         `json:"max_concurrent_vms,omitempty"`
	MaxTotalVCPUs    int                         `json:"max_total_vcpus,omitempty"`
	MaxTotalMemoryMB int                         `json:"max_total_memory_mb,omitempty"`
	SSHHost          string                      `json:"ssh_host"`
	Labels           map[string]string           `json:"labels,omitempty"`
	Instances        map[string]InstanceOverride `json:"instances,omitempty"`
}

func decodeProviderConfig(raw json.RawMessage) (ProviderConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg ProviderConfig
	if err := dec.Decode(&cfg); err != nil {
		return ProviderConfig{}, fmt.Errorf("%w: decode proxmox provider_config: %v", ErrInvalid, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ProviderConfig{}, fmt.Errorf("%w: proxmox provider_config has trailing JSON data", ErrInvalid)
	}
	return cfg, nil
}

func validateBaseProviderConfig(cfg *ProviderConfig) error {
	if !partPattern.MatchString(cfg.Node) || !partPattern.MatchString(cfg.Pool) ||
		!partPattern.MatchString(cfg.Storage) || cfg.Pool == "ra8ci-control" {
		return fmt.Errorf("%w: proxmox node, disposable pool, and storage are required", ErrInvalid)
	}
	if !bridgePattern.MatchString(cfg.Bridge) || cfg.Bridge == "vmbr0" {
		return fmt.Errorf("%w: proxmox bridge %q is outside disposable network policy", ErrInvalid, cfg.Bridge)
	}
	if !partPattern.MatchString(cfg.SSHHost) || isPersonalNetworkHost(cfg.SSHHost) {
		return fmt.Errorf("%w: proxmox ssh_host is missing or invalid", ErrInvalid)
	}
	if cfg.TemplateVMID < 9000 || cfg.TemplateVMID > 999999999 || !scaleset.ValidVMName(cfg.TemplateName) {
		return fmt.Errorf("%w: proxmox template_vmid and template_name are invalid", ErrInvalid)
	}
	if cfg.GuestOS == "" {
		cfg.GuestOS = "linux"
	}
	if !scaleset.ValidGuestOS(cfg.GuestOS) {
		return fmt.Errorf("%w: proxmox guest_os %q is invalid", ErrInvalid, cfg.GuestOS)
	}
	allowedOS, err := scaleset.NormalizeAllowedGuestOS(cfg.AllowedGuestOS)
	if err != nil {
		return fmt.Errorf("%w: proxmox %v", ErrInvalid, err)
	}
	cfg.AllowedGuestOS = allowedOS
	if !scaleset.GuestOSAllowed(cfg.GuestOS, cfg.AllowedGuestOS) {
		return fmt.Errorf("%w: proxmox guest_os %q is not allowed by allowed_guest_os %v", ErrInvalid, cfg.GuestOS, cfg.AllowedGuestOS)
	}
	if cfg.VMNamePrefix == "" || !scaleset.ValidVMName(cfg.VMNamePrefix+"0") {
		return fmt.Errorf("%w: proxmox vm_name_prefix %q is invalid", ErrInvalid, cfg.VMNamePrefix)
	}
	if !scaleset.ValidUserName(cfg.UserName) {
		return fmt.Errorf("%w: proxmox user_name %q is invalid", ErrInvalid, cfg.UserName)
	}
	if cfg.Cores == 0 {
		cfg.Cores = defaultCores
	}
	if cfg.MemoryMB == 0 {
		cfg.MemoryMB = defaultMemoryMB
	}
	if cfg.Cores < 1 || cfg.Cores > 128 || cfg.MemoryMB < 512 || cfg.MemoryMB > 1048576 {
		return fmt.Errorf("%w: proxmox cores or memory_mb out of bounds", ErrInvalid)
	}
	if cfg.MaxConcurrentVMs < 0 || cfg.MaxConcurrentVMs > 1000 {
		return fmt.Errorf("%w: proxmox max_concurrent_vms %d out of range [0,1000]", ErrInvalid, cfg.MaxConcurrentVMs)
	}
	if cfg.MaxTotalVCPUs < 0 || cfg.MaxTotalVCPUs > 4096 {
		return fmt.Errorf("%w: proxmox max_total_vcpus %d out of range [0,4096]", ErrInvalid, cfg.MaxTotalVCPUs)
	}
	if cfg.MaxTotalMemoryMB < 0 || cfg.MaxTotalMemoryMB > 16777216 {
		return fmt.Errorf("%w: proxmox max_total_memory_mb %d out of range [0,16777216]", ErrInvalid, cfg.MaxTotalMemoryMB)
	}
	return nil
}

func parseSubnetAndGateway(subnetStr, gwStr string) (netip.Prefix, netip.Addr, error) {
	subnet, err := netip.ParsePrefix(subnetStr)
	if err != nil || !subnet.Addr().Is4() || subnet.Bits() != 24 ||
		!subnet.Addr().IsPrivate() || subnet != subnet.Masked() {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("%w: ipv4_subnet must be a canonical private /24 prefix", ErrInvalid)
	}
	gw, err := netip.ParseAddr(gwStr)
	if err != nil || !gw.Is4() || !gw.IsPrivate() || !subnet.Contains(gw) {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("%w: ipv4_gateway must be inside ipv4_subnet", ErrInvalid)
	}
	gwOctet := gw.As4()[3]
	if gwOctet == 0 || gwOctet == 255 {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("%w: ipv4_gateway cannot be network or broadcast", ErrInvalid)
	}
	return subnet, gw, nil
}

func validateVMIDSets(cfg ProviderConfig) (map[int]struct{}, error) {
	allowed, err := checkedIDs(cfg.AllowedVMIDs)
	if err != nil || len(allowed) == 0 {
		return nil, fmt.Errorf("%w: proxmox allowed_vmids must be non-empty >= 9000", ErrInvalid)
	}
	templates := map[int]struct{}{cfg.TemplateVMID: {}}
	if err := checkDisjointIDs(allowed, templates); err != nil {
		return nil, err
	}
	excluded, err := checkedIDs(cfg.ExcludedVMIDs)
	if err != nil {
		return nil, fmt.Errorf("%w: proxmox excluded_vmids must be unique >= 9000", ErrInvalid)
	}
	if err := checkDisjointIDs(allowed, excluded); err != nil {
		return nil, fmt.Errorf("%w: allowed_vmids cannot include excluded VMIDs", ErrInvalid)
	}
	if err := checkDisjointIDs(templates, excluded); err != nil {
		return nil, fmt.Errorf("%w: template_vmid cannot appear in excluded_vmids", ErrInvalid)
	}
	for idStr := range cfg.Instances {
		vmid, parseErr := parseVMID(idStr)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: instances key %q is invalid", ErrInvalid, idStr)
		}
		if _, ok := allowed[vmid]; !ok {
			return nil, fmt.Errorf("%w: instances override %q is not in allowed_vmids", ErrInvalid, idStr)
		}
	}
	return allowed, nil
}

func resolveGuestIP(subnet netip.Prefix, gateway netip.Addr, offset, vmid int, overrideIP string) (string, error) {
	if overrideIP != "" {
		p, err := netip.ParsePrefix(overrideIP)
		if err != nil || !p.Addr().Is4() || p.Bits() != 24 || overrideIP != p.String() || !subnet.Contains(p.Addr()) {
			return "", fmt.Errorf("%w: override ipv4_address %q outside %s", ErrInvalid, overrideIP, subnet)
		}
		oct := p.Addr().As4()[3]
		if !p.Addr().IsPrivate() || p.Addr() == gateway || oct == 0 || oct == 255 {
			return "", fmt.Errorf("%w: override ipv4_address %q is invalid", ErrInvalid, overrideIP)
		}
		return p.String(), nil
	}
	octet := vmid + offset
	if octet < 1 || octet > 254 {
		return "", fmt.Errorf("%w: VMID %d + ipv4_host_offset %d yields invalid host octet %d", ErrInvalid, vmid, offset, octet)
	}
	base := subnet.Addr().As4()
	addr := netip.AddrFrom4([4]byte{base[0], base[1], base[2], byte(octet)})
	if !addr.IsPrivate() || addr == gateway || !subnet.Contains(addr) {
		return "", fmt.Errorf("%w: derived IP %s conflicts with gateway or subnet", ErrInvalid, addr)
	}
	return fmt.Sprintf("%s/24", addr.String()), nil
}

func resolveSlotProfile(cfg ProviderConfig, subnet netip.Prefix, gateway netip.Addr, vmid int) (labsupply.RunnerProfile, error) {
	idStr := strconv.Itoa(vmid)
	ov := cfg.Instances[idStr]
	name := ov.Name
	if name == "" {
		name = fmt.Sprintf("%s%d", cfg.VMNamePrefix, vmid)
	}
	if !scaleset.ValidVMName(name) || !strings.HasPrefix(name, cfg.VMNamePrefix) {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid VM name %q for prefix %q", ErrInvalid, name, cfg.VMNamePrefix)
	}
	runnerName := ov.RunnerName
	if runnerName == "" {
		runnerName = "runner-" + idStr
	}
	if !scaleset.ValidVMName(runnerName) {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid runner name %q", ErrInvalid, runnerName)
	}
	user := ov.UserName
	if user == "" {
		user = cfg.UserName
	}
	if !scaleset.ValidUserName(user) {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid guest user %q", ErrInvalid, user)
	}
	cores, mem := cfg.Cores, cfg.MemoryMB
	if ov.Cores != 0 {
		cores = ov.Cores
	}
	if ov.MemoryMB != 0 {
		mem = ov.MemoryMB
	}
	if cores < 1 || cores > 128 || mem < 512 || mem > 1048576 {
		return labsupply.RunnerProfile{}, fmt.Errorf("%w: invalid sizing for VMID %d", ErrInvalid, vmid)
	}
	ipCIDR, err := resolveGuestIP(subnet, gateway, cfg.IPv4HostOffset, vmid, ov.IPv4Address)
	if err != nil {
		return labsupply.RunnerProfile{}, err
	}
	return labsupply.RunnerProfile{
		GuestOS:     cfg.GuestOS,
		InstanceID:  idStr,
		Name:        name,
		RunnerName:  runnerName,
		IPv4Address: ipCIDR,
		IPv4Gateway: gateway.String(),
		UserName:    user,
		Cores:       cores,
		MemoryMB:    mem,
		Labels:      maps.Clone(cfg.Labels),
	}, nil
}

func resolveProviderTopology(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	cfg, err := decodeProviderConfig(raw)
	if err != nil {
		return labsupply.ResolvedTopology{}, err
	}
	if err := validateBaseProviderConfig(&cfg); err != nil {
		return labsupply.ResolvedTopology{}, err
	}
	subnet, gateway, err := parseSubnetAndGateway(cfg.IPv4Subnet, cfg.IPv4Gateway)
	if err != nil {
		return labsupply.ResolvedTopology{}, err
	}
	if _, err := validateVMIDSets(cfg); err != nil {
		return labsupply.ResolvedTopology{}, err
	}
	ids := make([]string, 0, len(cfg.AllowedVMIDs))
	profiles := make(map[string]labsupply.RunnerProfile, len(cfg.AllowedVMIDs))
	usedIPs := make(map[string]string, len(cfg.AllowedVMIDs))
	for _, vmid := range cfg.AllowedVMIDs {
		prof, err := resolveSlotProfile(cfg, subnet, gateway, vmid)
		if err != nil {
			return labsupply.ResolvedTopology{}, err
		}
		if prev, dup := usedIPs[prof.IPv4Address]; dup {
			return labsupply.ResolvedTopology{}, fmt.Errorf("%w: VMIDs %s and %s share IP %s", ErrInvalid, prev, prof.InstanceID, prof.IPv4Address)
		}
		usedIPs[prof.IPv4Address] = prof.InstanceID
		ids = append(ids, prof.InstanceID)
		profiles[prof.InstanceID] = prof
	}
	return labsupply.ResolvedTopology{
		Provider:       "proxmox",
		GuestOS:        cfg.GuestOS,
		Location:       cfg.Node,
		Scope:          cfg.Pool,
		Storage:        cfg.Storage,
		Network:        cfg.Bridge,
		TemplateID:     strconv.Itoa(cfg.TemplateVMID),
		TemplateName:   cfg.TemplateName,
		InstanceIDs:    ids,
		Profiles:       profiles,
		Labels:         maps.Clone(cfg.Labels),
		ProviderParsed: &cfg,
	}, nil
}
