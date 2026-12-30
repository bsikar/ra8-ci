// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package dashboard implements a strictly read-only, provider-agnostic fleet
// status API and embedded web UI for ra8-ci runner VMs across all configured
// and observed providers.
package dashboard

import (
	"context"
	"net/http"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// StoreReader exposes the read-only PostgreSQL queries needed by the dashboard.
type StoreReader interface {
	ListDashboardActiveVMs(ctx context.Context) ([]store.DashboardVM, error)
	ListDashboardRecentCompletedVMs(ctx context.Context, limit int) ([]store.DashboardVM, error)
	ListDashboardProviderStats(ctx context.Context) ([]store.DashboardProviderStat, error)
}

// scopedStoreReader is an optional StoreReader extension that pushes
// per-repository authorization filtering down into SQL queries.
type scopedStoreReader interface {
	ListDashboardActiveVMsForRepositories(ctx context.Context, repositories []string) ([]store.DashboardVM, error)
	ListDashboardRecentCompletedVMsForRepositories(ctx context.Context, limit int, repositories []string) ([]store.DashboardVM, error)
	ListDashboardProviderStatsForRepositories(ctx context.Context, repositories []string) ([]store.DashboardProviderStat, error)
}

// boardStoreReader is an optional StoreReader extension that exposes persisted
// HIL board snapshots for recovery and disconnect alerting.
type boardStoreReader interface {
	ListDashboardBoards(ctx context.Context) ([]board.Snapshot, error)
}

// HostProbeResult represents a sanitized live health/drain snapshot for a host.
type HostProbeResult struct {
	Host            string     `json:"host"`
	Role            string     `json:"role,omitempty"`
	VSwitch         string     `json:"vswitch,omitempty"`
	MaxConcurrent   int        `json:"max_concurrent_vms,omitempty"`
	MaxVCPUs        int        `json:"max_vcpus,omitempty"`
	MaxMemoryMB     int        `json:"max_memory_mb,omitempty"`
	AllowHIL        bool       `json:"allow_privileged_hil"`
	Disabled        bool       `json:"disabled,omitempty"`
	Reachable       bool       `json:"reachable"`
	Draining        bool       `json:"draining"`
	DrainNote       string     `json:"drain_note,omitempty"`
	Reasons         []string   `json:"reasons,omitempty"`
	ApolloStreaming bool       `json:"apollo_streaming,omitempty"`
	ActiveGames     []string   `json:"active_games,omitempty"`
	FreeMemoryMB    int        `json:"free_memory_mb,omitempty"`
	FreeDiskGB      int        `json:"free_disk_gb,omitempty"`
	RunningVMCount  int        `json:"running_vm_count,omitempty"`
	ProbeError      string     `json:"probe_error,omitempty"`
	CheckedAt       time.Time  `json:"checked_at,omitzero"`
	StaleSince      *time.Time `json:"stale_since,omitempty"`
}

// HostProber optionally probes a configured SSH host for live drain/free-resource state.
type HostProber interface {
	Probe(ctx context.Context, target hostProbeTarget) HostProbeResult
}

// Config configures the read-only fleet dashboard handler.
type Config struct {
	ConfigDir              string
	RecentLimit            int
	GitHubOwner            string
	HostProber             HostProber
	Now                    func() time.Time
	EnableProbing          bool
	BoardHeartbeatInterval time.Duration
	CacheMetricsFile       string
	CacheMetricsURL        string
	CacheMetricsToken      string
	CacheMetricsCAFile     string
	MCPHealthURL           string
	MCPHealthCAFile        string
	MCPHealthClient        *http.Client
}

// Overview is the top-level JSON payload returned by GET /api/overview.
type Overview struct {
	GeneratedAt    time.Time               `json:"generated_at"`
	Summary        FleetSummary            `json:"summary"`
	Cache          *CacheOverview          `json:"cache,omitempty"`
	CacheSavings   *CacheSavingsOverview   `json:"cache_savings,omitempty"`
	SpotRecovery   *SpotRecoveryOverview   `json:"spot_recovery,omitempty"`
	MCP            *MCPHealthOverview      `json:"mcp,omitempty"`
	PipelineHealth *PipelineHealthOverview `json:"pipeline_health,omitempty"`
	Alerts         []AlertItem             `json:"alerts"`
	Repositories   []RepoView              `json:"repositories"`
	Providers      []ProviderView          `json:"providers"`
	ActiveVMs      []VMView                `json:"active_vms"`
	RecentVMs      []VMView                `json:"recent_vms"`
	Boards         []BoardView             `json:"boards,omitempty"`
}

// BoardView summarizes persisted HIL board lease and liveness state.
type BoardView struct {
	BoardID        string     `json:"board_id"`
	Phase          string     `json:"phase"`
	Generation     uint64     `json:"generation"`
	AgentHighWater uint64     `json:"agent_high_water"`
	LeaseID        string     `json:"lease_id,omitempty"`
	Holder         string     `json:"holder,omitempty"`
	Overdue        bool       `json:"overdue,omitempty"`
	SilenceSeconds int64      `json:"silence_seconds,omitempty"`
	LastSeenAt     *time.Time `json:"last_seen_at,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

// CacheOverview exposes sanitized Zig build & artifact cache telemetry.
type CacheOverview struct {
	Enabled            bool                `json:"enabled"`
	Backend            string              `json:"backend,omitempty"`
	Status             string              `json:"status"`
	Hits               uint64              `json:"hits"`
	Misses             uint64              `json:"misses"`
	HitRatePercent     float64             `json:"hit_rate_percent"`
	Puts               uint64              `json:"puts"`
	Evictions          uint64              `json:"evictions"`
	CorruptObjects     uint64              `json:"corrupt_objects"`
	BytesDownloaded    uint64              `json:"bytes_downloaded"`
	BytesUploaded      uint64              `json:"bytes_uploaded"`
	StoredBytes        int64               `json:"stored_bytes"`
	MaxBytes           int64               `json:"max_bytes"`
	UtilizationPercent float64             `json:"utilization_percent"`
	ObjectCount        int                 `json:"object_count"`
	UpdatedAt          time.Time           `json:"updated_at,omitempty"`
	Repositories       []CacheRepoOverview `json:"repositories,omitempty"`
}

// CacheRepoOverview exposes per-repository cache hit-rate, bandwidth, and storage.
type CacheRepoOverview struct {
	Repository      string  `json:"repository"`
	Hits            uint64  `json:"hits"`
	Misses          uint64  `json:"misses"`
	HitRatePercent  float64 `json:"hit_rate_percent"`
	Puts            uint64  `json:"puts"`
	Evictions       uint64  `json:"evictions"`
	CorruptObjects  uint64  `json:"corrupt_objects"`
	BytesDownloaded uint64  `json:"bytes_downloaded"`
	BytesUploaded   uint64  `json:"bytes_uploaded"`
	StoredBytes     int64   `json:"stored_bytes"`
	ObjectCount     int     `json:"object_count"`
}

// FleetSummary aggregates live VM states across all repositories and providers.
type FleetSummary struct {
	ActiveTotal             int `json:"active_total"`
	Running                 int `json:"running"`
	Provisioning            int `json:"provisioning"`
	Registered              int `json:"registered"`
	Stopping                int `json:"stopping"`
	UnknownOutcome          int `json:"unknown_outcome"`
	TotalConfiguredCapacity int `json:"total_configured_capacity"`
	Completed24h            int `json:"completed_24h"`
	ActiveProviders         int `json:"active_providers"`
	ConfiguredRepositories  int `json:"configured_repositories"`
}

// AlertItem highlights actionable fleet conditions (unknown outcome, budget cap, draining host, kill-switch).
type AlertItem struct {
	Severity   string `json:"severity"`
	Category   string `json:"category"`
	Provider   string `json:"provider,omitempty"`
	Repository string `json:"repository,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	Message    string `json:"message"`
}

// RepoView represents one controller/repository and its ordered priority provider chain.
type RepoView struct {
	Name               string     `json:"name"`
	Repository         string     `json:"repository"`
	GuestOS            string     `json:"guest_os,omitempty"`
	ActiveTotal        int        `json:"active_total"`
	ConfiguredCapacity int        `json:"configured_capacity"`
	Tiers              []TierView `json:"tiers"`
}

// TierView describes one priority tier inside a repository's provider chain.
type TierView struct {
	TierIndex         int               `json:"tier_index"`
	Priority          int               `json:"priority"`
	Role              string            `json:"role"`
	Provider          string            `json:"provider"`
	ActiveVMs         int               `json:"active_vms"`
	MaxConcurrentVMs  int               `json:"max_concurrent_vms"`
	ConfiguredSlots   int               `json:"configured_slots"`
	AllowsHIL         bool              `json:"allows_hil"`
	ProjectLabel      string            `json:"project_label,omitempty"`
	Regions           []string          `json:"regions,omitempty"`
	MachineType       string            `json:"machine_type,omitempty"`
	ProvisioningModel string            `json:"provisioning_model,omitempty"`
	Budget            *BudgetView       `json:"budget,omitempty"`
	KillSwitch        *KillSwitchView   `json:"kill_switch,omitempty"`
	Hosts             []HostProbeResult `json:"hosts,omitempty"`
}

// ProviderView aggregates state, capacity, spend, and host health for one provider.
type ProviderView struct {
	Provider           string            `json:"provider"`
	LowestPriority     int               `json:"lowest_priority"`
	ActiveVMs          int               `json:"active_vms"`
	Running            int               `json:"running"`
	Provisioning       int               `json:"provisioning"`
	Registered         int               `json:"registered"`
	Stopping           int               `json:"stopping"`
	UnknownOutcome     int               `json:"unknown_outcome"`
	ConfiguredCapacity int               `json:"configured_capacity"`
	Completed24h       int               `json:"completed_24h"`
	Spend24hUSD        float64           `json:"spend_24h_usd,omitempty"`
	Spend30dUSD        float64           `json:"spend_30d_usd,omitempty"`
	ProjectLabel       string            `json:"project_label,omitempty"`
	Regions            []string          `json:"regions,omitempty"`
	MachineType        string            `json:"machine_type,omitempty"`
	ProvisioningModel  string            `json:"provisioning_model,omitempty"`
	Budget             *BudgetView       `json:"budget,omitempty"`
	KillSwitch         *KillSwitchView   `json:"kill_switch,omitempty"`
	Hosts              []HostProbeResult `json:"hosts,omitempty"`
}

// KillSwitchView exposes sanitized billing and kill-switch status for cloud providers.
type KillSwitchView struct {
	Enabled        bool    `json:"enabled"`
	BillingEnabled *bool   `json:"billing_enabled,omitempty"`
	Triggered      bool    `json:"triggered,omitempty"`
	State          string  `json:"state,omitempty"`
	ThresholdUSD   float64 `json:"threshold_usd,omitempty"`
}

// BudgetView exposes sanitized budget/spend figures without any credentials.
type BudgetView struct {
	BudgetName        string    `json:"budget_name,omitempty"`
	DailySpendUSD     float64   `json:"daily_spend_usd"`
	DailyLimitUSD     float64   `json:"daily_limit_usd,omitempty"`
	EffectiveSpendUSD float64   `json:"effective_spend_usd,omitempty"`
	BudgetLimitUSD    float64   `json:"budget_limit_usd,omitempty"`
	MaxSpendUSD       float64   `json:"max_spend_usd,omitempty"`
	PercentUsed       float64   `json:"percent_used,omitempty"`
	LimitReached      bool      `json:"limit_reached"`
	Stale             bool      `json:"stale,omitempty"`
	UpdatedAt         time.Time `json:"updated_at,omitzero"`
}

// VMView is the sanitized API representation of one active or recently completed VM.
type VMView struct {
	ID                 string     `json:"id"`
	Provider           string     `json:"provider"`
	InstanceID         string     `json:"instance_id"`
	VMName             string     `json:"vm_name"`
	Repository         string     `json:"repository"`
	ScaleSetID         int64      `json:"scale_set_id"`
	State              string     `json:"state"`
	Location           string     `json:"location"`
	Scope              string     `json:"scope"`
	JobID              string     `json:"job_id"`
	WorkflowRunID      int64      `json:"workflow_run_id"`
	WorkflowAttempt    int        `json:"workflow_attempt"`
	WorkflowRef        string     `json:"workflow_ref"`
	CommitSHA          string     `json:"commit_sha"`
	GitHubRunURL       string     `json:"github_run_url,omitempty"`
	ExternalRunnerName string     `json:"external_runner_name,omitempty"`
	UnknownOutcome     bool       `json:"unknown_outcome"`
	CleanupRequested   bool       `json:"cleanup_requested"`
	Claimed            bool       `json:"claimed"`
	AgeSeconds         int64      `json:"age_seconds"`
	DurationSeconds    int64      `json:"duration_seconds,omitempty"`
	EstimatedCostUSD   float64    `json:"estimated_cost_usd,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	EndedAt            *time.Time `json:"ended_at,omitempty"`
}
