// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"benchci/internal/github"
	"benchci/internal/store"
	"benchci/labsupply"
	"benchci/privatefile"
	"benchci/scaleset"
)

const (
	envControllerConfigFile  = "RA8CI_CONTROLLER_CONFIG_FILE"
	envTerraformStateKeyFile = "RA8CI_TERRAFORM_STATE_KEY_FILE"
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

type controllerPolicyCfg struct {
	WorkflowRules []github.WorkflowRule `json:"workflow_rules"`
	Repository    string                `json:"repository"`
	WorkflowRefs  []string              `json:"workflow_refs"`
	Events        []string              `json:"events"`
	JobNames      []string              `json:"job_names"`
	Labels        []string              `json:"labels"`
}

func (cfg controllerPolicyCfg) newPolicy(owner string) (*github.Policy, error) {
	if cfg.WorkflowRules == nil {
		return github.NewPolicy(owner, cfg.Repository, cfg.WorkflowRefs, cfg.Events, cfg.JobNames, cfg.Labels)
	}
	if cfg.WorkflowRefs != nil || cfg.Events != nil || cfg.JobNames != nil {
		return nil, errors.New("workflow_rules cannot be combined with workflow_refs, events or job_names")
	}
	return github.NewWorkflowPolicy(owner, cfg.Repository, cfg.WorkflowRules, cfg.Labels)
}

type controllerRunnerPackageCfg struct {
	ArchivePath     string `json:"archive_path"`
	ArchiveSHA256   string `json:"archive_sha256"`
	AgentBinaryPath string `json:"agent_binary_path"`
	AgentBinarySHA  string `json:"agent_binary_sha256"`
	ListenerVersion string `json:"listener_version"`
}

type controllerConfig struct {
	Actor                 string                     `json:"actor"`
	RepositoryRoot        string                     `json:"repository_root"`
	RuntimeDirectory      string                     `json:"runtime_directory"`
	Node                  string                     `json:"node"`
	Pool                  string                     `json:"pool"`
	Storage               string                     `json:"storage"`
	Bridge                string                     `json:"bridge"`
	TemplateVMID          int                        `json:"template_vmid"`
	TemplateName          string                     `json:"template_name"`
	VMIDs                 []int                      `json:"vm_ids"`
	CleanupApprovalID     string                     `json:"cleanup_approval_id"`
	OpenBaoAddress        string                     `json:"openbao_address"`
	OpenBaoKVMount        string                     `json:"openbao_kv_mount"`
	OpenBaoSecretPath     string                     `json:"openbao_secret_path"`
	TerraformBinaryPath   string                     `json:"terraform_binary_path"`
	TerraformVersion      string                     `json:"terraform_version"`
	WrapperHome           string                     `json:"wrapper_home"`
	UnclaimedLeaseSeconds int                        `json:"unclaimed_lease_seconds"`
	StateBackend          controllerStateBackendCfg  `json:"state_backend"`
	Policy                controllerPolicyCfg        `json:"policy"`
	RunnerPackage         controllerRunnerPackageCfg `json:"runner_package"`
	runnerNetworks        map[int]labsupply.RunnerNetwork
	runnerVMNames         map[int]string
}

func loadControllerConfig(path string) (controllerConfig, error) {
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
	if err := validateControllerConfig(&cfg); err != nil {
		return controllerConfig{}, err
	}
	return cfg, nil
}

func validateControllerConfig(cfg *controllerConfig) error {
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
	return nil
}

func resolveControllerTopology(cfg *controllerConfig) error {
	if labsupply.ResolveTopology == nil {
		return errors.New("no runner topology policy registered")
	}
	if len(cfg.VMIDs) == 0 {
		return errors.New("controller configuration requires at least one disposable VMID")
	}
	profiles, err := labsupply.ResolveTopology(labsupply.Topology{
		Node: cfg.Node, Pool: cfg.Pool, Storage: cfg.Storage, Bridge: cfg.Bridge,
		TemplateVMID: cfg.TemplateVMID, TemplateName: cfg.TemplateName, RequestedVMIDs: cfg.VMIDs,
	})
	if err != nil {
		return fmt.Errorf("validate controller topology: %w", err)
	}
	names := make(map[int]string, len(cfg.VMIDs))
	usedNames := make(map[string]bool, len(cfg.VMIDs))
	for _, vmid := range cfg.VMIDs {
		profile, ok := profiles[vmid]
		if !ok || !scaleset.ValidVMName(profile.VMName) || profile.IPv4Address == "" || profile.IPv4Gateway == "" || profile.UserName == "" ||
			labsupply.VMIDAllowed == nil || !labsupply.VMIDAllowed(vmid) {
			return fmt.Errorf("controller VMID %d does not have an approved runner profile", vmid)
		}
		if _, dup := names[vmid]; dup {
			return fmt.Errorf("controller VMID %d is listed twice", vmid)
		}
		if usedNames[profile.VMName] {
			return fmt.Errorf("controller VMID %d shares its runner name", vmid)
		}
		usedNames[profile.VMName] = true
		names[vmid] = profile.VMName
	}
	cfg.runnerNetworks = profiles
	cfg.runnerVMNames = names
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
