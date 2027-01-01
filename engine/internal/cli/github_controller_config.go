// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const (
	envControllerConfigFile  = "RA8_CI_CONTROLLER_CONFIG_FILE"
	envTerraformStateKeyFile = "RA8_CI_TERRAFORM_STATE_KEY_FILE"
	maxControllerConfigBytes = 256 << 10
	maxTerraformStateKeySize = 4096
	maxRunnerBinaryFileBytes = 512 << 20
)

var (
	sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	digestHexPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type controllerStateBackendCfg struct {
	ServerURL             string `json:"server_url"`
	ClientCertificateFile string `json:"client_certificate_file"`
	ClientPrivateKeyFile  string `json:"client_private_key_file"`
	ServerCABundleFile    string `json:"server_ca_bundle_file"`
}

type controllerHILArtifactUploadCfg struct {
	ServerURL           string   `json:"server_url"`
	ServerCABundleFile  string   `json:"server_ca_bundle_file"`
	UploadKeyFile       string   `json:"upload_key_file"`
	AllowedWorkflowRefs []string `json:"allowed_workflow_refs"`
	AllowedJobNames     []string `json:"allowed_job_names,omitempty"`
	uploadKey           []byte
}

type controllerPolicyCfg struct {
	WorkflowRules []github.WorkflowRule `json:"workflow_rules"`
	Repository    string                `json:"repository"`
	Labels        []string              `json:"labels"`
}

func (cfg controllerPolicyCfg) newPolicy(owner string) (*github.Policy, error) {
	return github.NewWorkflowPolicy(owner, cfg.Repository, cfg.WorkflowRules, cfg.Labels)
}

type controllerRunnerPackageCfg struct {
	ArchivePath     string `json:"archive_path"`
	ArchiveSHA256   string `json:"archive_sha256"`
	AgentBinaryPath string `json:"agent_binary_path"`
	AgentBinarySHA  string `json:"agent_binary_sha256"`
	ListenerVersion string `json:"listener_version"`
}

type controllerOverflowTierCfg struct {
	ConfigFile       string   `json:"config_file"`
	Priority         int      `json:"priority,omitempty"`
	MaxConcurrentVMs int      `json:"max_concurrent_vms,omitempty"`
	MaxPerRepoVMs    int      `json:"max_per_repo_vms,omitempty"`
	AllowedGuestOS   []string `json:"allowed_guest_os,omitempty"`
}

type controllerConfig struct {
	Actor                         string                          `json:"actor"`
	RepositoryRoot                string                          `json:"repository_root"`
	RuntimeDirectory              string                          `json:"runtime_directory"`
	Provider                      string                          `json:"provider"`
	AllowedGuestOS                []string                        `json:"allowed_guest_os,omitempty"`
	ProviderConfig                json.RawMessage                 `json:"provider_config"`
	CleanupApprovalID             string                          `json:"cleanup_approval_id"`
	OpenBaoAddress                string                          `json:"openbao_address"`
	OpenBaoKVMount                string                          `json:"openbao_kv_mount"`
	OpenBaoSecretPath             string                          `json:"openbao_secret_path"`
	TerraformBinaryPath           string                          `json:"terraform_binary_path"`
	TerraformVersion              string                          `json:"terraform_version"`
	WrapperHome                   string                          `json:"wrapper_home"`
	UnclaimedLeaseSeconds         int                             `json:"unclaimed_lease_seconds"`
	PostBootIdleTimeoutSeconds    int                             `json:"post_boot_idle_timeout_seconds,omitempty"`
	StateBackend                  controllerStateBackendCfg       `json:"state_backend"`
	Policy                        controllerPolicyCfg             `json:"policy"`
	RunnerPackage                 controllerRunnerPackageCfg      `json:"runner_package"`
	MaxRunners                    int                             `json:"max_runners,omitempty"`
	MaxConcurrentVMs              int                             `json:"max_concurrent_vms,omitempty"`
	MaxPerRepoVMs                 int                             `json:"max_per_repo_vms,omitempty"`
	AllowNonCloudDispatchOverflow bool                            `json:"allow_non_cloud_dispatch_overflow,omitempty"`
	MaxCloudVMs                   int                             `json:"max_cloud_vms,omitempty"`
	HourlyCostUSD                 float64                         `json:"hourly_cost_usd,omitempty"`
	DailySpendCapUSD              float64                         `json:"daily_spend_cap_usd,omitempty"`
	MonthlySpendCapUSD            float64                         `json:"monthly_spend_cap_usd,omitempty"`
	NightlyBudgetThresholdPercent float64                         `json:"nightly_budget_threshold_percent,omitempty"`
	HILArtifactUpload             *controllerHILArtifactUploadCfg `json:"hil_artifact_upload,omitempty"`
	Cache                         *controllerCacheCfg             `json:"cache,omitempty"`
	FallbackConfigFile            string                          `json:"fallback_config_file,omitempty"`
	FallbackConfigFiles           []string                        `json:"fallback_config_files,omitempty"`
	DemandAdapters                []string                        `json:"demand_adapters,omitempty"`
	OverflowTiers                 []controllerOverflowTierCfg     `json:"overflow_tiers,omitempty"`
	driver                        labsupply.Driver
	topology                      labsupply.ResolvedTopology
	instanceNames                 map[string]string
	runnerNames                   map[string]string
}

func loadControllerConfig(path string) (controllerConfig, error) {
	return loadControllerConfigWithDepth(path, 0)
}

func loadControllerConfigWithDepth(path string, depth int) (controllerConfig, error) {
	if strings.TrimSpace(path) != path || path == "" || !filepath.IsAbs(path) {
		return controllerConfig{}, errors.New("controller configuration path must be absolute")
	}
	if err := privatefile.Check(path); err != nil {
		return controllerConfig{}, fmt.Errorf("controller configuration file policy: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		return controllerConfig{}, fmt.Errorf("open controller configuration: %w", err)
	}
	defer file.Close()
	if err := privatefile.CheckFile(file); err != nil {
		return controllerConfig{}, fmt.Errorf("controller configuration descriptor policy: %w", err)
	}
	info, err := file.Stat()
	if err != nil || info.Size() < 1 || info.Size() > maxControllerConfigBytes {
		return controllerConfig{}, errors.New("controller configuration exceeds size bounds")
	}
	dec := json.NewDecoder(io.LimitReader(file, maxControllerConfigBytes))
	dec.DisallowUnknownFields()
	var cfg controllerConfig
	if err := dec.Decode(&cfg); err != nil {
		return controllerConfig{}, fmt.Errorf("decode controller configuration: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return controllerConfig{}, errors.New("controller configuration contains trailing JSON data")
	}
	if err := validateControllerConfigWithDepth(&cfg, depth); err != nil {
		return controllerConfig{}, err
	}
	return cfg, nil
}

func validateControllerConfigWithDepth(cfg *controllerConfig, depth int) error {
	if strings.TrimSpace(cfg.Actor) == "" || len(cfg.Actor) > 256 ||
		!filepath.IsAbs(cfg.RepositoryRoot) || !filepath.IsAbs(cfg.RuntimeDirectory) ||
		!filepath.IsAbs(cfg.TerraformBinaryPath) || !filepath.IsAbs(cfg.WrapperHome) {
		return errors.New("controller configuration has invalid actor or directory paths")
	}
	if err := resolveControllerTopology(cfg); err != nil {
		return err
	}
	if !store.ValidID(cfg.CleanupApprovalID) {
		return errors.New("controller configuration requires a valid cleanup_approval_id UUID")
	}
	lease := time.Duration(cfg.UnclaimedLeaseSeconds) * time.Second
	if !store.ValidUnclaimedLease(lease) {
		return errors.New("controller unclaimed_lease_seconds is outside supported bounds")
	}
	if cfg.MaxRunners < 0 || cfg.MaxRunners > 1000 {
		return errors.New("controller max_runners must be between 0 and 1000")
	}
	if cfg.MaxConcurrentVMs < 0 || cfg.MaxConcurrentVMs > 1000 {
		return errors.New("controller max_concurrent_vms must be between 0 and 1000")
	}
	if cfg.MaxPerRepoVMs < 0 || cfg.MaxPerRepoVMs > 1000 {
		return errors.New("controller max_per_repo_vms must be between 0 and 1000")
	}
	if !(store.CloudGuardrailOptions{
		MaxCloudVMs:        cfg.MaxCloudVMs,
		HourlyCostUSD:      cfg.HourlyCostUSD,
		DailySpendCapUSD:   cfg.DailySpendCapUSD,
		MonthlySpendCapUSD: cfg.MonthlySpendCapUSD,
	}).Valid() {
		return errors.New("controller cloud cost or concurrency guardrails are outside supported bounds")
	}
	if cfg.NightlyBudgetThresholdPercent < 0 || cfg.NightlyBudgetThresholdPercent > 100 {
		return errors.New("controller nightly_budget_threshold_percent must be between 0 and 100")
	}
	if cfg.PostBootIdleTimeoutSeconds != 0 {
		idleTimeout := time.Duration(cfg.PostBootIdleTimeoutSeconds) * time.Second
		if !store.ValidPostBootIdleTimeout(idleTimeout) {
			return errors.New("controller post_boot_idle_timeout_seconds is outside supported bounds")
		}
	}
	if cfg.OpenBaoAddress != "" && !strings.HasPrefix(cfg.OpenBaoAddress, "http://") && !strings.HasPrefix(cfg.OpenBaoAddress, "https://") {
		return errors.New("controller openbao_address must use http or https")
	}
	if strings.TrimSpace(cfg.OpenBaoKVMount) == "" || strings.TrimSpace(cfg.OpenBaoSecretPath) == "" ||
		strings.TrimSpace(cfg.TerraformVersion) == "" {
		return errors.New("controller configuration requires OpenBao mount/path and Terraform version")
	}
	if !strings.HasPrefix(cfg.StateBackend.ServerURL, "https://") ||
		!filepath.IsAbs(cfg.StateBackend.ClientCertificateFile) ||
		!filepath.IsAbs(cfg.StateBackend.ClientPrivateKeyFile) ||
		!filepath.IsAbs(cfg.StateBackend.ServerCABundleFile) {
		return errors.New("controller state_backend configuration is incomplete")
	}
	if err := privatefile.Check(cfg.StateBackend.ClientPrivateKeyFile); err != nil {
		return fmt.Errorf("state backend client private key: %w", err)
	}
	if !filepath.IsAbs(cfg.RunnerPackage.ArchivePath) || !sha256HexPattern.MatchString(cfg.RunnerPackage.ArchiveSHA256) ||
		!filepath.IsAbs(cfg.RunnerPackage.AgentBinaryPath) || !sha256HexPattern.MatchString(cfg.RunnerPackage.AgentBinarySHA) ||
		strings.TrimSpace(cfg.RunnerPackage.ListenerVersion) == "" {
		return errors.New("controller runner_package configuration is incomplete")
	}
	if err := validateDemandAdapters(cfg.DemandAdapters); err != nil {
		return err
	}
	if err := validateHILArtifactUploadProvider(cfg.Provider, cfg.HILArtifactUpload); err != nil {
		return err
	}
	if err := validateHILArtifactUploadCfg(cfg.HILArtifactUpload); err != nil {
		return err
	}
	if err := validateControllerCacheCfg(cfg.Cache); err != nil {
		return err
	}
	if err := validateFallbackConfigs(cfg, depth); err != nil {
		return err
	}
	return nil
}

func (cfg controllerConfig) hasFallbackConfig() bool {
	return cfg.FallbackConfigFile != "" || len(cfg.FallbackConfigFiles) > 0 || len(cfg.OverflowTiers) > 0
}

func (cfg controllerConfig) resolvedFallbackTiers() []controllerOverflowTierCfg {
	switch {
	case len(cfg.OverflowTiers) > 0:
		out := make([]controllerOverflowTierCfg, len(cfg.OverflowTiers))
		copy(out, cfg.OverflowTiers)
		hasPriority := false
		for _, t := range out {
			if t.Priority > 0 {
				hasPriority = true
				break
			}
		}
		if hasPriority {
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
		out := make([]controllerOverflowTierCfg, 0, len(cfg.FallbackConfigFiles))
		for i, path := range cfg.FallbackConfigFiles {
			out = append(out, controllerOverflowTierCfg{
				ConfigFile: path,
				Priority:   i + 1,
			})
		}
		return out
	case cfg.FallbackConfigFile != "":
		return []controllerOverflowTierCfg{{
			ConfigFile: cfg.FallbackConfigFile,
			Priority:   1,
		}}
	default:
		return nil
	}
}

func (cfg controllerConfig) fallbackConfigPaths() []string {
	tiers := cfg.resolvedFallbackTiers()
	if len(tiers) == 0 {
		return nil
	}
	paths := make([]string, len(tiers))
	for i, t := range tiers {
		paths[i] = t.ConfigFile
	}
	return paths
}

func (cfg controllerConfig) primaryFallbackConfigFile() string {
	tiers := cfg.resolvedFallbackTiers()
	if len(tiers) == 0 {
		return ""
	}
	return tiers[0].ConfigFile
}

func validateFallbackConfigs(cfg *controllerConfig, depth int) error {
	declared := 0
	if cfg.FallbackConfigFile != "" {
		declared++
	}
	if len(cfg.FallbackConfigFiles) > 0 {
		declared++
	}
	if len(cfg.OverflowTiers) > 0 {
		declared++
	}
	if declared == 0 {
		return nil
	}
	if declared > 1 {
		return errors.New("controller config may set only one of fallback_config_file, fallback_config_files, or overflow_tiers")
	}
	if depth > 0 {
		return errors.New("controller fallback tier cannot itself declare fallback_config_file, fallback_config_files, or overflow_tiers")
	}
	tiers := cfg.resolvedFallbackTiers()
	seenPaths := make(map[string]bool, len(tiers))
	for i, tier := range tiers {
		if tier.Priority < 0 {
			return fmt.Errorf("controller overflow tier %d priority must be >= 0", i)
		}
		if tier.MaxConcurrentVMs < 0 || tier.MaxConcurrentVMs > 1000 {
			return fmt.Errorf("controller overflow tier %d max_concurrent_vms must be between 0 and 1000", i)
		}
		if tier.MaxPerRepoVMs < 0 || tier.MaxPerRepoVMs > 1000 {
			return fmt.Errorf("controller overflow tier %d max_per_repo_vms must be between 0 and 1000", i)
		}
		path := tier.ConfigFile
		if path == "" || strings.TrimSpace(path) != path || !filepath.IsAbs(path) {
			return errors.New("controller fallback config path must be a clean absolute path")
		}
		clean := filepath.Clean(path)
		if seenPaths[clean] {
			return fmt.Errorf("duplicate controller fallback config path %s", path)
		}
		seenPaths[clean] = true
		if err := privatefile.Check(path); err != nil {
			return fmt.Errorf("controller fallback config policy (%s): %w", path, err)
		}
		fb, err := loadControllerConfigWithDepth(path, depth+1)
		if err != nil {
			return fmt.Errorf("load fallback config %s: %w", path, err)
		}
		if fb.Policy.Repository != cfg.Policy.Repository {
			return fmt.Errorf("fallback config %s repository %q differs from primary repository %q",
				path, fb.Policy.Repository, cfg.Policy.Repository)
		}
		allowedOS, err := scaleset.NormalizeAllowedGuestOS(tier.AllowedGuestOS)
		if err != nil {
			return fmt.Errorf("controller overflow tier %d (%s): %w", i, path, err)
		}
		if len(allowedOS) > 0 {
			if !scaleset.GuestOSAllowed(fb.topology.GuestOS, allowedOS) {
				return fmt.Errorf("fallback config %s guest_os %q is not allowed by overflow tier allowed_guest_os %v",
					path, fb.topology.GuestOS, allowedOS)
			}
			for _, id := range fb.topology.InstanceIDs {
				if prof, ok := fb.topology.Profiles[id]; ok && !scaleset.GuestOSAllowed(prof.GuestOS, allowedOS) {
					return fmt.Errorf("fallback config %s instance %q guest_os %q is not allowed by overflow tier allowed_guest_os %v",
						path, id, prof.GuestOS, allowedOS)
				}
			}
		}
	}
	return nil
}

func resolveControllerTopology(cfg *controllerConfig) error {
	if !scaleset.ValidProviderName(cfg.Provider) {
		return errors.New("controller configuration requires a valid provider name")
	}
	driver, ok := labsupply.Lookup(cfg.Provider)
	if !ok {
		return fmt.Errorf("unknown scale-set provider %q (registered: %s)",
			cfg.Provider, strings.Join(labsupply.Providers(), ", "))
	}
	trimmed := bytes.TrimSpace(cfg.ProviderConfig)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return errors.New("controller configuration requires provider_config")
	}
	topology, err := driver.ResolveConfig(cfg.ProviderConfig)
	if err != nil {
		return fmt.Errorf("validate controller provider %q topology: %w", cfg.Provider, err)
	}
	if topology.Provider != "" && topology.Provider != cfg.Provider {
		return fmt.Errorf("provider %q returned mismatched provider name %q", cfg.Provider, topology.Provider)
	}
	topology.Provider = cfg.Provider
	if topology.GuestOS == "" {
		topology.GuestOS = "linux"
	}
	if !scaleset.ValidGuestOS(topology.GuestOS) ||
		!scaleset.ValidResourcePart(topology.Location) || !scaleset.ValidResourcePart(topology.Scope) ||
		!scaleset.ValidResourcePart(topology.Storage) || !scaleset.ValidResourcePart(topology.Network) ||
		!scaleset.ValidInstanceID(topology.TemplateID) || !scaleset.ValidVMName(topology.TemplateName) ||
		len(topology.InstanceIDs) == 0 {
		return errors.New("resolved provider topology is incomplete")
	}
	allowedOS, err := scaleset.NormalizeAllowedGuestOS(cfg.AllowedGuestOS)
	if err != nil {
		return fmt.Errorf("controller configuration %q: %w", cfg.Provider, err)
	}
	cfg.AllowedGuestOS = allowedOS
	if len(cfg.AllowedGuestOS) > 0 && !scaleset.GuestOSAllowed(topology.GuestOS, cfg.AllowedGuestOS) {
		return fmt.Errorf("controller provider %q guest_os %q is not allowed by allowed_guest_os %v",
			cfg.Provider, topology.GuestOS, cfg.AllowedGuestOS)
	}
	instanceNames := make(map[string]string, len(topology.InstanceIDs))
	runnerNames := make(map[string]string, len(topology.InstanceIDs))
	usedInstanceNames := make(map[string]bool, len(topology.InstanceIDs))
	usedRunnerNames := make(map[string]bool, len(topology.InstanceIDs))
	for _, id := range topology.InstanceIDs {
		if !scaleset.ValidInstanceID(id) || id == topology.TemplateID {
			return fmt.Errorf("resolved controller instance ID %q is invalid or conflicts with template", id)
		}
		if _, dup := instanceNames[id]; dup {
			return fmt.Errorf("controller instance ID %q is listed twice", id)
		}
		profile, ok := topology.Profiles[id]
		if ok && profile.GuestOS == "" {
			profile.GuestOS = topology.GuestOS
			topology.Profiles[id] = profile
		}
		if !ok || !scaleset.ValidGuestOS(profile.GuestOS) || !scaleset.ValidVMName(profile.Name) ||
			!scaleset.ValidUserName(profile.UserName) ||
			profile.Cores <= 0 || profile.MemoryMB <= 0 {
			return fmt.Errorf("controller instance %q does not have an approved runner profile", id)
		}
		if len(cfg.AllowedGuestOS) > 0 && !scaleset.GuestOSAllowed(profile.GuestOS, cfg.AllowedGuestOS) {
			return fmt.Errorf("controller instance %q guest_os %q is not allowed by allowed_guest_os %v",
				id, profile.GuestOS, cfg.AllowedGuestOS)
		}
		runnerName := profile.RunnerName
		if runnerName == "" {
			runnerName = "runner-" + id
		}
		if !scaleset.ValidVMName(runnerName) {
			return fmt.Errorf("controller instance %q has invalid runner name %q", id, runnerName)
		}
		if usedInstanceNames[profile.Name] {
			return fmt.Errorf("controller instance %q shares its instance name %q", id, profile.Name)
		}
		if usedRunnerNames[runnerName] {
			return fmt.Errorf("controller instance %q shares its runner name %q", id, runnerName)
		}
		usedInstanceNames[profile.Name] = true
		usedRunnerNames[runnerName] = true
		instanceNames[id] = profile.Name
		runnerNames[id] = runnerName
	}
	cfg.driver = driver
	cfg.topology = topology
	cfg.instanceNames = instanceNames
	cfg.runnerNames = runnerNames
	return nil
}

func loadTerraformStateKey(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%s is required", envTerraformStateKeyFile)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat Terraform state key: %w", err)
	}
	if !info.Mode().IsRegular() || privatefile.Check(path) != nil {
		return nil, errors.New("Terraform state key must be a regular file readable only by its owner")
	}
	handle, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open Terraform state key: %w", err)
	}
	defer handle.Close()
	opened, err := handle.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() < 1 || opened.Size() > maxTerraformStateKeySize ||
		privatefile.CheckFile(handle) != nil {
		return nil, errors.New("Terraform state key changed or exceeds policy bounds")
	}
	encoded, err := io.ReadAll(io.LimitReader(handle, maxTerraformStateKeySize+1))
	defer clear(encoded)
	if err != nil || int64(len(encoded)) != opened.Size() {
		return nil, errors.New("read Terraform state key")
	}
	trimmed := strings.TrimRight(string(encoded), "\r\n")
	decoded, err := base64.StdEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode Terraform state key: %w", err)
	}
	if len(decoded) != 32 {
		clear(decoded)
		return nil, errors.New("Terraform state key must decode to 32 bytes")
	}
	return decoded, nil
}

func sha256FileHex(path string, maxBytes int64) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxBytes {
		return "", fmt.Errorf("file %s is unavailable or outside size bounds", path)
	}
	handle, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer handle.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, io.LimitReader(handle, maxBytes+1)); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// isRemoteCloudProvider reports whether provider runs on remote cloud
// infrastructure (Azure/GCP/AWS/etc.) rather than on-prem hardware.
func isRemoteCloudProvider(provider string) bool {
	prov := strings.ToLower(strings.TrimSpace(provider))
	return prov != "" && prov != "proxmox" && prov != "hyperv" && prov != "container"
}

func validateHILArtifactUploadProvider(provider string, hilCfg *controllerHILArtifactUploadCfg) error {
	if hilCfg == nil {
		return nil
	}
	prov := strings.ToLower(strings.TrimSpace(provider))
	if isRemoteCloudProvider(prov) {
		return fmt.Errorf("controller hil_artifact_upload is forbidden on remote cloud provider %q (use on-prem hardware tiers only)", prov)
	}
	return nil
}

func validateHILArtifactUploadCfg(hilCfg *controllerHILArtifactUploadCfg) error {
	if hilCfg == nil {
		return nil
	}
	if !strings.HasPrefix(hilCfg.ServerURL, "https://") ||
		!filepath.IsAbs(hilCfg.ServerCABundleFile) ||
		!filepath.IsAbs(hilCfg.UploadKeyFile) ||
		len(hilCfg.AllowedWorkflowRefs) == 0 {
		return errors.New("controller hil_artifact_upload configuration is incomplete")
	}
	caInfo, err := os.Stat(hilCfg.ServerCABundleFile)
	if err != nil || !caInfo.Mode().IsRegular() || caInfo.Size() == 0 {
		return errors.New("controller hil_artifact_upload server_ca_bundle_file is missing or empty")
	}
	for _, ref := range hilCfg.AllowedWorkflowRefs {
		if strings.TrimSpace(ref) != ref || ref == "" {
			return errors.New("controller hil_artifact_upload allowed_workflow_refs contains an invalid entry")
		}
	}
	for _, name := range hilCfg.AllowedJobNames {
		if strings.TrimSpace(name) != name || name == "" {
			return errors.New("controller hil_artifact_upload allowed_job_names contains an invalid entry")
		}
	}
	key, err := hilstore.LoadKeyFile(hilCfg.UploadKeyFile)
	if err != nil {
		return fmt.Errorf("controller hil_artifact_upload key: %w", err)
	}
	hilCfg.uploadKey = key
	return nil
}
