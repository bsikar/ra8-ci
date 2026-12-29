// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const managedByValue = "ra8-ci"

// VMNotes is the structured JSON stored in Hyper-V VM.Notes for ownership,
// reservation verification, and job_id orphan reaping.
type VMNotes struct {
	ManagedBy           string `json:"managed_by"`
	ScaleSet            string `json:"scale_set,omitempty"`
	ReservationID       string `json:"reservation_id"`
	CreationOperationID string `json:"creation_operation_id"`
	RunID               string `json:"run_id,omitempty"`
	JobID               string `json:"job_id,omitempty"`
	InstanceID          string `json:"instance_id"`
	ConfigDigest        string `json:"config_digest"`
	CreatedAt           string `json:"created_at"`
	TemplateSHA256      string `json:"template_sha256"`
	Host                string `json:"host"`
}

// ParseVMNotes decodes a Hyper-V VM's Notes field as structured ra8-ci JSON.
func ParseVMNotes(raw string) (*VMNotes, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return nil, errors.New("VM notes do not contain ra8-ci JSON metadata")
	}
	var notes VMNotes
	if err := json.Unmarshal([]byte(trimmed), &notes); err != nil {
		return nil, fmt.Errorf("parse VM notes JSON: %w", err)
	}
	return &notes, nil
}

// IsManaged reports whether the notes prove ownership by ra8-ci.
func (n *VMNotes) IsManaged() bool {
	return n != nil && n.ManagedBy == managedByValue
}

// CreatedTime parses the RFC3339 timestamp stored in VMNotes.CreatedAt.
func (n *VMNotes) CreatedTime() (time.Time, bool) {
	if n == nil || strings.TrimSpace(n.CreatedAt) == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, strings.TrimSpace(n.CreatedAt)); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

// HostStatus captures live host health, capacity, and desktop drain/preemption state.
type HostStatus struct {
	Host            string    `json:"host"`
	Role            string    `json:"role"`
	Draining        bool      `json:"draining"`
	Reasons         []string  `json:"reasons"`
	ApolloStreaming bool      `json:"apollo_streaming"`
	ActiveGames     []string  `json:"active_games"`
	FreeMemoryMB    int       `json:"free_memory_mb"`
	FreeDiskGB      int       `json:"free_disk_gb"`
	RunningVMCount  int       `json:"running_vm_count"`
	CheckedAt       time.Time `json:"checked_at"`
}

// TemplateInfo reports the observed state of a golden parent VHDX on a host.
type TemplateInfo struct {
	Path      string `json:"path"`
	Exists    bool   `json:"exists"`
	ReadOnly  bool   `json:"read_only"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// HostVM is one observed Hyper-V VM returned by a HostExecutor.
type HostVM struct {
	Name           string   `json:"name"`
	ID             string   `json:"id"`
	State          string   `json:"state"`
	ProcessorCount int      `json:"processor_count"`
	MemoryMB       int      `json:"memory_mb"`
	Notes          string   `json:"notes"`
	VHDPaths       []string `json:"vhd_paths"`
	DVDPaths       []string `json:"dvd_paths"`
	IPv4Addresses  []string `json:"ipv4_addresses"`

	parsedNotes *VMNotes
}

// ParsedNotes returns the decoded VMNotes, caching it on the record.
func (v *HostVM) ParsedNotes() *VMNotes {
	if v == nil {
		return nil
	}
	if v.parsedNotes != nil {
		return v.parsedNotes
	}
	parsed, err := ParseVMNotes(v.Notes)
	if err != nil {
		return nil
	}
	v.parsedNotes = parsed
	return parsed
}

// NormalizedState converts Hyper-V VMState strings into scaleset VM states.
func (v HostVM) NormalizedState() string {
	switch strings.ToLower(strings.TrimSpace(v.State)) {
	case "running":
		return "running"
	case "off", "saved", "stopped", "paused":
		return "stopped"
	case "starting", "resuming":
		return "starting"
	case "stopping", "saving", "pausing":
		return "stopping"
	default:
		return strings.ToLower(strings.TrimSpace(v.State))
	}
}

// CreateVMRequest carries the validated inputs needed to provision one ephemeral
// differencing-disk Hyper-V VM in the Off ("stopped") state.
type CreateVMRequest struct {
	Name               string
	Generation         int
	Cores              int
	MemoryMB           int
	VSwitch            string
	ParentVHDPath      string
	DiffVHDPath        string
	VMDir              string
	SeedISOPath        string
	GuestOS            string
	UserName           string
	SSHPublicKey       string
	GuestSSHPort       int
	SecureBootTemplate string
	NotesJSON          string
}

// VMArtifacts identifies host-local files created for an ephemeral runner VM.
type VMArtifacts struct {
	DiffVHDPath string
	SeedISOPath string
	VMDir       string
}

// OrphanFile describes a candidate leftover differencing .vhdx or seed .iso file.
type OrphanFile struct {
	Path       string    `json:"path"`
	ModifiedAt time.Time `json:"modified_at"`
	SizeBytes  int64     `json:"size_bytes"`
	IsDir      bool      `json:"is_dir,omitempty"`
}

// HostExecutor abstracts transport and host-side Hyper-V operations so the
// scheduler and VM lifecycle stay completely decoupled from SSH vs pull-agent.
type HostExecutor interface {
	ProbeHost(ctx context.Context, host HostConfig) (HostStatus, error)
	VerifyTemplate(ctx context.Context, host HostConfig, expectedSHA256 string) (TemplateInfo, error)
	SwitchPresent(ctx context.Context, host HostConfig, switchName string) (bool, error)
	ListManagedVMs(ctx context.Context, host HostConfig) ([]HostVM, error)
	GetVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error)
	CreateDiffVM(ctx context.Context, host HostConfig, req CreateVMRequest) (HostVM, error)
	StartVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error)
	StopVM(ctx context.Context, host HostConfig, vmName string, turnOff bool) (HostVM, error)
	DestroyVM(ctx context.Context, host HostConfig, vmName string, artifacts VMArtifacts) error
	GetVMIPv4(ctx context.Context, host HostConfig, vmName string) (string, error)
	ListOrphanVHDs(ctx context.Context, host HostConfig) ([]OrphanFile, error)
	RemoveFile(ctx context.Context, host HostConfig, path string) error
}

// ExecutorFactory builds a HostExecutor for a specific host configuration.
type ExecutorFactory func(host HostConfig) (HostExecutor, error)
