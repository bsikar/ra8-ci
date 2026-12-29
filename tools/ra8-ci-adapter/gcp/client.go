// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
)

const (
	labelManagedBy      = "managed-by"
	labelManagedByVal   = "ra8-ci"
	labelScaleSet       = "scale-set"
	labelReservationID  = "reservation"
	labelRunID          = "run"
	labelInstanceID     = "instance"
	labelZone           = "zone"
	metaManagedBy       = "ra8-managed-by"
	metaScaleSet        = "ra8-scale-set"
	metaReservationID   = "ra8-reservation-id"
	metaOperationID     = "ra8-operation-id"
	metaRunID           = "ra8-run-id"
	metaInstanceID      = "ra8-instance-id"
	metaConfigDigest    = "ra8-config-digest"
	metaCreatedAt       = "ra8-created-at"
	metaZone            = "ra8-zone"
	maxZoneQueryWorkers = 6
)

var (
	idPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{40,128}$`)
)

type reservationSSHKeyStore struct {
	mu   sync.RWMutex
	keys map[string]string
}

func newReservationSSHKeyStore() *reservationSSHKeyStore {
	return &reservationSSHKeyStore{keys: make(map[string]string)}
}

func (s *reservationSSHKeyStore) Set(reservationID, pubKey string) error {
	if strings.TrimSpace(reservationID) == "" || strings.TrimSpace(pubKey) == "" {
		return fmt.Errorf("%w: reservation ID and SSH public key are required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[reservationID] = strings.TrimSpace(pubKey)
	return nil
}

func (s *reservationSSHKeyStore) Get(reservationID string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.keys[reservationID]
	return v, ok
}

func (s *reservationSSHKeyStore) Delete(reservationID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, reservationID)
}

type pendingVMUsage struct {
	vmName string
	zone   string
	vcpus  int
}

type localVMUsage struct {
	zone  string
	vcpus int
	gen   uint64
}

// Client implements scaleset.Controller and orphan reaping for GCP Spot VMs.
type Client struct {
	cfg         ProviderConfig
	topology    labsupply.ResolvedTopology
	compute     ComputeAPI
	billing     BillingAPI
	sshKeys     *reservationSSHKeyStore
	now         func() time.Time
	passwordGen func() (string, error)
	budget      *budgetTracker

	mu               sync.Mutex
	zoneCooldown     map[string]time.Time
	vmZone           map[string]string
	pendingTokens    map[uint64]pendingVMUsage
	nextPendingToken uint64
	commitGen        uint64
	activeLocalVMs   map[string]localVMUsage
}

var _ scaleset.Controller = (*Client)(nil)

// New constructs a GCP Controller using the provided Compute and Billing APIs.
func New(cfg ProviderConfig, topology labsupply.ResolvedTopology, computeAPI ComputeAPI, billingAPI BillingAPI, sshKeys *reservationSSHKeyStore) (*Client, error) {
	if err := validateAndNormalizeConfig(&cfg); err != nil {
		return nil, err
	}
	if computeAPI == nil {
		return nil, fmt.Errorf("%w: gcp controller requires non-nil compute client", ErrInvalid)
	}
	if sshKeys == nil {
		sshKeys = newReservationSSHKeyStore()
	}
	c := &Client{
		cfg:            cfg,
		topology:       topology,
		compute:        computeAPI,
		billing:        billingAPI,
		sshKeys:        sshKeys,
		now:            func() time.Time { return time.Now().UTC() },
		passwordGen:    generateEphemeralWindowsPassword,
		zoneCooldown:   make(map[string]time.Time),
		vmZone:         make(map[string]string),
		pendingTokens:  make(map[uint64]pendingVMUsage),
		activeLocalVMs: make(map[string]localVMUsage),
	}
	c.setBudgetTracker(newBudgetTracker(cfg, billingAPI, c.now))
	return c, nil
}

func (c *Client) setBudgetTracker(t *budgetTracker) {
	c.budget = t
	if t != nil {
		t.now = func() time.Time { return c.now() }
	}
}

// CheckBudget evaluates GCP billingEnabled status and local estimated spend caps.
func (c *Client) CheckBudget(ctx context.Context) (labsupply.BudgetSnapshot, error) {
	if c == nil {
		return labsupply.BudgetSnapshot{}, fmt.Errorf("%w: nil gcp client", ErrInvalid)
	}
	if c.budget == nil {
		return labsupply.BudgetSnapshot{
			Provider:  providerName,
			CheckedAt: c.now().UTC(),
		}, nil
	}
	return c.budget.CheckBudget(ctx)
}

func ptr[T any](v T) *T { return &v }

func metadataValue(meta *compute.Metadata, key string) string {
	if meta == nil {
		return ""
	}
	for _, item := range meta.Items {
		if item != nil && item.Key == key && item.Value != nil {
			return *item.Value
		}
	}
	return ""
}

func labelValue(labels map[string]string, key string) string {
	if labels == nil {
		return ""
	}
	return labels[key]
}

func isManagedInstance(inst *compute.Instance) bool {
	if inst == nil {
		return false
	}
	return labelValue(inst.Labels, labelManagedBy) == labelManagedByVal &&
		(metadataValue(inst.Metadata, metaManagedBy) == "" || metadataValue(inst.Metadata, metaManagedBy) == labelManagedByVal)
}

func isManagedDisk(disk *compute.Disk) bool {
	if disk == nil {
		return false
	}
	return labelValue(disk.Labels, labelManagedBy) == labelManagedByVal
}

func shortHexDigest(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:20])
}

func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNotFound) {
		return true
	}
	var gErr *googleapi.Error
	if errors.As(err, &gErr) && gErr.Code == http.StatusNotFound {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "was not found") || strings.Contains(lower, "notfound")
}

func isQuotaOrStockoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrQuotaExhausted) {
		return true
	}
	var gErr *googleapi.Error
	if errors.As(err, &gErr) {
		if gErr.Code == http.StatusTooManyRequests || gErr.Code == http.StatusServiceUnavailable {
			return true
		}
		for _, item := range gErr.Errors {
			r := strings.ToLower(item.Reason)
			if strings.Contains(r, "quota") || strings.Contains(r, "stockout") ||
				strings.Contains(r, "resource_pool_exhausted") || strings.Contains(r, "ratelimit") {
				return true
			}
		}
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "quota_exceeded") ||
		strings.Contains(lower, "zone_resource_pool_exhausted") ||
		strings.Contains(lower, "zone_resource_pool_exhausted_with_details") ||
		strings.Contains(lower, "preemptible_cpus") ||
		strings.Contains(lower, "stockout") ||
		strings.Contains(lower, "resource_exhausted")
}

func isBillingDisabledError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrBillingDisabled) {
		return true
	}
	var gErr *googleapi.Error
	if errors.As(err, &gErr) && gErr.Code == http.StatusForbidden {
		for _, item := range gErr.Errors {
			switch strings.ToLower(strings.TrimSpace(item.Reason)) {
			case "billing_disabled", "accountdisabled", "billingnotactive":
				return true
			}
		}
		if len(gErr.Details) > 0 {
			if raw, mErr := json.Marshal(gErr.Details); mErr == nil {
				if strings.Contains(strings.ToLower(string(raw)), "billing_disabled") {
					return true
				}
			}
		}
		combined := strings.ToLower(gErr.Message + " " + gErr.Body)
		if strings.Contains(combined, "billing_disabled") ||
			strings.Contains(combined, "billing must be enabled") ||
			(strings.Contains(combined, "billing account") &&
				(strings.Contains(combined, "not found") ||
					strings.Contains(combined, "disabled") ||
					strings.Contains(combined, "not enabled") ||
					strings.Contains(combined, "closed"))) {
			return true
		}
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "billing_disabled") || strings.Contains(lower, "billing must be enabled") {
		return true
	}
	if strings.Contains(lower, "billing account") &&
		(strings.Contains(lower, "not found") ||
			strings.Contains(lower, "disabled") ||
			strings.Contains(lower, "not enabled") ||
			strings.Contains(lower, "closed")) {
		return true
	}
	return false
}

func (c *Client) markBillingDisabled() {
	if c != nil && c.budget != nil {
		c.budget.MarkBillingDisabled(c.now())
	}
}

func classifyGCPError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrBillingDisabled) {
		return err
	}
	if isBillingDisabledError(err) {
		return fmt.Errorf("%w (%w, %w): %v", ErrBillingDisabled, ErrBudgetExhausted, ErrUnavailable, err)
	}
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) ||
		errors.Is(err, ErrDenied) || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrSettling) ||
		errors.Is(err, ErrProtocol) || errors.Is(err, ErrBudgetExhausted) || errors.Is(err, ErrQuotaExhausted) {
		return err
	}
	if isNotFoundError(err) {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	var gErr *googleapi.Error
	if errors.As(err, &gErr) {
		switch gErr.Code {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("%w: %v", ErrDenied, err)
		case http.StatusConflict, http.StatusPreconditionFailed:
			return fmt.Errorf("%w: %v", ErrConflict, err)
		case http.StatusBadRequest:
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
	}
	if isQuotaOrStockoutError(err) {
		return fmt.Errorf("%w: %v", ErrQuotaExhausted, err)
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

func (c *Client) validIdentity(id scaleset.Identity) bool {
	if !scaleset.ValidInstanceID(id.InstanceID) || !scaleset.ValidVMName(id.Name) {
		return false
	}
	if !idPattern.MatchString(id.ReservationID) || !idPattern.MatchString(id.CreationOperationID) {
		return false
	}
	_, ok := c.topology.Profiles[id.InstanceID]
	return ok
}

func (c *Client) getVMZone(vmName string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	z, ok := c.vmZone[vmName]
	return z, ok && z != ""
}

func (c *Client) setVMZone(vmName, zone string) {
	c.mu.Lock()
	c.vmZone[vmName] = zone
	c.mu.Unlock()
}

func (c *Client) clearVMZone(vmName string) {
	c.mu.Lock()
	delete(c.vmZone, vmName)
	delete(c.activeLocalVMs, vmName)
	c.mu.Unlock()
}

func (c *Client) inCooldownLocked(zone string, now time.Time) bool {
	until, ok := c.zoneCooldown[zone]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(c.zoneCooldown, zone)
		return false
	}
	return true
}

func (c *Client) setCooldownForError(zone string, err error) {
	dur := c.cfg.cooldownDuration()
	if isQuotaOrStockoutError(err) && c.cfg.allocationCooldownDuration() > dur {
		dur = c.cfg.allocationCooldownDuration()
	}
	if dur <= 0 {
		return
	}
	until := c.now().Add(dur)
	c.mu.Lock()
	c.zoneCooldown[zone] = until
	c.mu.Unlock()
}

func (c *Client) currentCommitGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.commitGen
}

func (c *Client) commitPendingZone(token uint64, vmName, zone string) {
	c.mu.Lock()
	delete(c.pendingTokens, token)
	c.vmZone[vmName] = zone
	c.commitGen++
	c.activeLocalVMs[vmName] = localVMUsage{
		zone:  zone,
		vcpus: c.cfg.Cores,
		gen:   c.commitGen,
	}
	c.mu.Unlock()
}

func (c *Client) findVM(ctx context.Context, vmName string) (string, *compute.Instance, error) {
	if cachedZone, ok := c.getVMZone(vmName); ok {
		inst, err := c.compute.GetInstance(ctx, c.cfg.ProjectID, cachedZone, vmName)
		if err == nil {
			return cachedZone, inst, nil
		}
		if !isNotFoundError(err) {
			if isBillingDisabledError(err) {
				c.markBillingDisabled()
			}
			return "", nil, classifyGCPError(err)
		}
		c.clearVMZone(vmName)
	}
	if len(c.cfg.Zones) <= 1 {
		for _, z := range c.cfg.Zones {
			inst, err := c.compute.GetInstance(ctx, c.cfg.ProjectID, z, vmName)
			if err == nil {
				c.setVMZone(vmName, z)
				return z, inst, nil
			}
			if !isNotFoundError(err) {
				if isBillingDisabledError(err) {
					c.markBillingDisabled()
				}
				return "", nil, classifyGCPError(err)
			}
		}
		return "", nil, fmt.Errorf("%w: gcp instance %q not found in any configured zone", ErrNotFound, vmName)
	}

	type probeResult struct {
		zone  string
		inst  *compute.Instance
		found bool
		err   error
	}
	results := make([]probeResult, len(c.cfg.Zones))
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sem := make(chan struct{}, maxZoneQueryWorkers)
	var wg sync.WaitGroup
	for i, z := range c.cfg.Zones {
		wg.Add(1)
		go func(idx int, zone string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				return
			}
			inst, err := c.compute.GetInstance(probeCtx, c.cfg.ProjectID, zone, vmName)
			if err == nil {
				results[idx] = probeResult{zone: zone, inst: inst, found: true}
				cancel()
				return
			}
			if !isNotFoundError(err) && probeCtx.Err() == nil {
				results[idx] = probeResult{err: classifyGCPError(err)}
				cancel()
			}
		}(i, z)
	}
	wg.Wait()
	var firstErr error
	for _, res := range results {
		if res.found {
			c.setVMZone(vmName, res.zone)
			return res.zone, res.inst, nil
		}
		if firstErr == nil && res.err != nil {
			firstErr = res.err
		}
	}
	if firstErr != nil {
		if isBillingDisabledError(firstErr) {
			c.markBillingDisabled()
		}
		return "", nil, firstErr
	}
	if ctx.Err() != nil {
		return "", nil, classifyGCPError(ctx.Err())
	}
	return "", nil, fmt.Errorf("%w: gcp instance %q not found in any configured zone", ErrNotFound, vmName)
}

func (c *Client) findVMByInstanceID(ctx context.Context, instanceID string) (string, *compute.Instance, error) {
	prof, ok := c.topology.Profiles[instanceID]
	if !ok {
		return "", nil, fmt.Errorf("%w: unknown instance slot %q", ErrInvalid, instanceID)
	}
	return c.findVM(ctx, prof.Name)
}

func resolveVMStatus(inst *compute.Instance) string {
	if inst == nil {
		return "stopped"
	}
	switch strings.ToUpper(strings.TrimSpace(inst.Status)) {
	case "RUNNING":
		return "running"
	case "TERMINATED", "STOPPED":
		return "stopped"
	case "PROVISIONING", "STAGING":
		return "starting"
	case "STOPPING", "SUSPENDING", "SUSPENDED":
		return "stopping"
	case "REPAIRING":
		return "failed"
	default:
		return "stopped"
	}
}

func vmConfigDigest(inst *compute.Instance, zone string) string {
	if inst != nil {
		if d := metadataValue(inst.Metadata, metaConfigDigest); digestPattern.MatchString(d) {
			return d
		}
	}
	var name, mt, resID, opID string
	if inst != nil {
		name = inst.Name
		mt = inst.MachineType
		resID = metadataValue(inst.Metadata, metaReservationID)
		opID = metadataValue(inst.Metadata, metaOperationID)
	}
	return shortHexDigest(name, zone, mt, resID, opID)
}

func validSSHPublicKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n'\"`$\\") {
		return false
	}
	return strings.HasPrefix(trimmed, "ssh-ed25519 ") ||
		strings.HasPrefix(trimmed, "ssh-rsa ") ||
		strings.HasPrefix(trimmed, "ecdsa-sha2-")
}

func generateEphemeralWindowsPassword() (string, error) {
	const (
		lower   = "abcdefghijkmnopqrstuvwxyz"
		upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		digits  = "23456789"
		special = "!@#%^&*-_+="
		all     = lower + upper + digits + special
	)
	pick := func(charset string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return 0, err
		}
		return charset[n.Int64()], nil
	}
	buf := make([]byte, 32)
	req := []string{lower, upper, digits, special}
	for i, cs := range req {
		ch, err := pick(cs)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	for i := len(req); i < len(buf); i++ {
		ch, err := pick(all)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	return string(buf), nil
}

const linuxEnsureSSHHostKeysScript = `#!/usr/bin/env bash
set -eu
echo "[ra8-startup] checking sshd host keys"
mkdir -p /run/sshd
chmod 0755 /run/sshd
if ! test -s /etc/ssh/ssh_host_ed25519_key || ! /usr/sbin/sshd -t >/dev/null 2>&1; then
  echo "[ra8-startup] regenerating /etc/ssh/ssh_host_* keys"
  rm -f /etc/ssh/ssh_host_*
  /usr/bin/ssh-keygen -A
fi
systemctl reset-failed ssh.service ssh.socket 2>/dev/null || true
systemctl start ssh.socket 2>/dev/null || true
systemctl restart ssh.service 2>/dev/null || true
echo "[ra8-startup] ssh.service=$(systemctl is-active ssh.service 2>/dev/null || true) ssh.socket=$(systemctl is-active ssh.socket 2>/dev/null || true)"
mkdir -p /etc/profile.d
cat >/etc/profile.d/ra8-zig-cache.sh <<'ZIGCACHE'
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$HOME/.cache/zig}"
ZIGCACHE
chmod 0644 /etc/profile.d/ra8-zig-cache.sh || true
`

func buildLinuxStartupScript(custom string) string {
	trimmed := strings.TrimSpace(custom)
	if trimmed == "" {
		return linuxEnsureSSHHostKeysScript
	}
	if !strings.HasPrefix(trimmed, "#!") {
		return linuxEnsureSSHHostKeysScript + "\n" + trimmed + "\n"
	}
	firstLine, rest, _ := strings.Cut(trimmed, "\n")
	if strings.Contains(firstLine, "bash") || strings.HasSuffix(strings.TrimSpace(firstLine), "/sh") {
		return linuxEnsureSSHHostKeysScript + "\n" + strings.TrimSpace(rest) + "\n"
	}
	return fmt.Sprintf(`%s
tmp_custom=$(mktemp)
trap 'rm -f "$tmp_custom"' EXIT
cat <<'RA8_CUSTOM_STARTUP' >"$tmp_custom"
%s
RA8_CUSTOM_STARTUP
chmod +x "$tmp_custom"
"$tmp_custom"
`, linuxEnsureSSHHostKeysScript, trimmed)
}

func buildWindowsSSHStartupScript(userName, sshPubKey string) string {
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$key = '%s'
$sshDir = 'C:\ProgramData\ssh'
New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
$adminAuth = Join-Path $sshDir 'administrators_authorized_keys'
Set-Content -Path $adminAuth -Value $key -Encoding Ascii -Force
icacls $adminAuth /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
$userProfileDir = 'C:\Users\%s'
if (Test-Path $userProfileDir) {
  $userSshDir = Join-Path $userProfileDir '.ssh'
  New-Item -ItemType Directory -Force -Path $userSshDir | Out-Null
  icacls $userSshDir /inheritance:r /grant '%s:F' /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
  $userAuth = Join-Path $userSshDir 'authorized_keys'
  Set-Content -Path $userAuth -Value $key -Encoding Ascii -Force
  icacls $userAuth /inheritance:r /grant '%s:F' /grant 'SYSTEM:F' | Out-Null
}
try {
  New-Item -ItemType Directory -Force -Path 'C:\ProgramData\ra8\zig-cache', 'C:\ProgramData\ra8-ci-cache' | Out-Null
  if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('ZIG_GLOBAL_CACHE_DIR', 'Machine'))) {
    [Environment]::SetEnvironmentVariable('ZIG_GLOBAL_CACHE_DIR', 'C:\ProgramData\ra8\zig-cache', 'Machine')
  }
} catch {}
Restart-Service sshd -ErrorAction SilentlyContinue
`, sshPubKey, userName, userName, userName)
}
