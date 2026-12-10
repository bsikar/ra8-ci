// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// Re-export engine scaleset sentinels for package callers/tests.
var (
	ErrInvalid         = scaleset.ErrInvalid
	ErrDenied          = scaleset.ErrDenied
	ErrNotFound        = scaleset.ErrNotFound
	ErrConflict        = scaleset.ErrConflict
	ErrUnavailable     = scaleset.ErrUnavailable
	ErrSettling        = scaleset.ErrSettling
	ErrUnknownOutcome  = scaleset.ErrUnknownOutcome
	ErrProtocol        = scaleset.ErrProtocol
	ErrBudgetExhausted = labsupply.ErrBudgetExhausted
	ErrQuotaExhausted  = labsupply.ErrQuotaExhausted
)

var (
	digestPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	idPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

const (
	tagManagedBy     = "managed-by"
	tagManagedByVal  = "ra8-ci"
	tagScaleSet      = "scale-set"
	tagReservationID = "reservation-id"
	tagRunID         = "run-id"
	tagInstanceID    = "instance-id"
	tagOperationID   = "creation-operation-id"
	tagConfigDigest  = "config-digest"
	tagCreatedAt     = "created-at"
	tagRegion        = "region"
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

// Client implements scaleset.Controller and orphan reaping for Azure VMs.
type Client struct {
	cfg         ProviderConfig
	topology    labsupply.ResolvedTopology
	compute     ComputeAPI
	network     NetworkAPI
	sshKeys     *reservationSSHKeyStore
	now         func() time.Time
	passwordGen func() (string, error)
	budget      *budgetTracker
	nsgSync     *nsgSyncer

	mu                 sync.Mutex
	regionCooldown     map[string]time.Time
	vmRegion           map[string]string
	pendingRegionVCPUs map[string]int
	pendingVMs         int
	pendingVCPUs       int
}

var _ scaleset.Controller = (*Client)(nil)

// New constructs an Azure Controller using the provided Compute/Network APIs.
func New(cfg ProviderConfig, topology labsupply.ResolvedTopology, compute ComputeAPI, network NetworkAPI, sshKeys *reservationSSHKeyStore) (*Client, error) {
	if err := validateAndNormalizeConfig(&cfg); err != nil {
		return nil, err
	}
	if compute == nil || network == nil {
		return nil, fmt.Errorf("%w: azure controller requires non-nil compute and network clients", ErrInvalid)
	}
	if sshKeys == nil {
		sshKeys = newReservationSSHKeyStore()
	}
	c := &Client{
		cfg:                cfg,
		topology:           topology,
		compute:            compute,
		network:            network,
		sshKeys:            sshKeys,
		now:                func() time.Time { return time.Now().UTC() },
		passwordGen:        generateEphemeralWindowsPassword,
		regionCooldown:     make(map[string]time.Time),
		vmRegion:           make(map[string]string),
		pendingRegionVCPUs: make(map[string]int),
		nsgSync:            newNSGSyncer(),
	}
	if cfg.Budget != nil {
		c.setBudgetTracker(newBudgetTracker(cfg, nil, nil))
	}
	return c, nil
}

func (c *Client) setBudgetTracker(t *budgetTracker) {
	c.budget = t
	if t != nil {
		t.now = func() time.Time { return c.now() }
	}
}

// CheckBudget evaluates current Azure and local spend against configured caps.
func (c *Client) CheckBudget(ctx context.Context) (labsupply.BudgetSnapshot, error) {
	if c == nil {
		return labsupply.BudgetSnapshot{}, fmt.Errorf("%w: nil azure client", ErrInvalid)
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

func ptrStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func tagValue(tags map[string]*string, key string) string {
	if tags == nil {
		return ""
	}
	return ptrStr(tags[key])
}

func isManagedTag(tags map[string]*string) bool {
	return tagValue(tags, tagManagedBy) == tagManagedByVal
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
	var respErr *azcore.ResponseError
	if errors.As(err, &respErr) {
		if respErr.StatusCode == http.StatusNotFound {
			return true
		}
		code := strings.ToLower(respErr.ErrorCode)
		if code == "resourcenotfound" || code == "resourcegroupnotfound" || code == "notfound" {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "resourcenotfound") || strings.Contains(msg, "resourcegroupnotfound")
}

func isQuotaOrAllocationError(err error) bool {
	if err == nil {
		return false
	}
	var code, msg string
	var status int
	var respErr *azcore.ResponseError
	if errors.As(err, &respErr) {
		code = strings.ToLower(respErr.ErrorCode)
		status = respErr.StatusCode
	}
	msg = strings.ToLower(err.Error())
	if status == http.StatusTooManyRequests {
		return true
	}
	switch code {
	case "quotaexceeded", "allocationfailed", "zonalallocationfailed",
		"overconstrainedallocationrequest", "overconstrainedzonalallocationrequest",
		"skunotavailable":
		return true
	case "operationnotallowed":
		if strings.Contains(msg, "quota") || strings.Contains(msg, "vcpu") || strings.Contains(msg, "exceed") {
			return true
		}
	}
	return strings.Contains(msg, "quotaexceeded") ||
		strings.Contains(msg, "allocationfailed") ||
		strings.Contains(msg, "zonalallocationfailed") ||
		strings.Contains(msg, "skunotavailable") ||
		strings.Contains(msg, "exceeded") && strings.Contains(msg, "quota")
}

func classifyAzureError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrSettling) {
		return err
	}
	if isNotFoundError(err) {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	var respErr *azcore.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("%w: %v", ErrDenied, err)
		case http.StatusConflict:
			return fmt.Errorf("%w: %v", ErrConflict, err)
		case http.StatusBadRequest:
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

func (c *Client) setCooldown(location string) {
	d := c.cfg.cooldownDuration()
	if d <= 0 {
		return
	}
	c.mu.Lock()
	c.regionCooldown[location] = c.now().Add(d)
	c.mu.Unlock()
}

func (c *Client) inCooldown(location string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inCooldownLocked(location, now)
}

func (c *Client) inCooldownLocked(location string, now time.Time) bool {
	until, ok := c.regionCooldown[location]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(c.regionCooldown, location)
		return false
	}
	return true
}

func (c *Client) setVMRegion(vmName, location string) {
	if vmName == "" || location == "" {
		return
	}
	c.mu.Lock()
	c.vmRegion[vmName] = location
	c.mu.Unlock()
}

func (c *Client) clearVMRegion(vmName string) {
	c.mu.Lock()
	delete(c.vmRegion, vmName)
	c.mu.Unlock()
}

func (c *Client) getVMRegion(vmName string) (RegionConfig, bool) {
	c.mu.Lock()
	loc := c.vmRegion[vmName]
	c.mu.Unlock()
	if loc == "" {
		return RegionConfig{}, false
	}
	return c.regionByLocation(loc)
}

func (c *Client) regionByLocation(loc string) (RegionConfig, bool) {
	for _, r := range c.cfg.Regions {
		if r.Location == loc {
			return r, true
		}
	}
	return RegionConfig{}, false
}

func (c *Client) validIdentity(id scaleset.Identity) bool {
	if c == nil || !scaleset.ValidInstanceID(id.InstanceID) || !scaleset.ValidVMName(id.Name) {
		return false
	}
	prof, ok := c.topology.Profiles[id.InstanceID]
	if !ok || prof.Name != id.Name {
		return false
	}
	if id.Location != "" && id.Location != c.topology.Location {
		return false
	}
	if id.Scope != "" && id.Scope != c.topology.Scope {
		return false
	}
	if id.Storage != "" && id.Storage != c.topology.Storage {
		return false
	}
	if id.ReservationID != "" && !idPattern.MatchString(id.ReservationID) {
		return false
	}
	if id.CreationOperationID != "" && !idPattern.MatchString(id.CreationOperationID) {
		return false
	}
	return true
}

func (c *Client) findVM(ctx context.Context, vmName string) (RegionConfig, armcompute.VirtualMachine, error) {
	if cached, ok := c.getVMRegion(vmName); ok {
		vm, err := c.compute.GetVM(ctx, cached.ResourceGroup, vmName, true)
		if err == nil {
			return cached, vm, nil
		}
		if !isNotFoundError(err) {
			return RegionConfig{}, armcompute.VirtualMachine{}, classifyAzureError(err)
		}
		c.clearVMRegion(vmName)
	}
	for _, r := range c.cfg.Regions {
		vm, err := c.compute.GetVM(ctx, r.ResourceGroup, vmName, true)
		if err == nil {
			c.setVMRegion(vmName, r.Location)
			return r, vm, nil
		}
		if !isNotFoundError(err) {
			return RegionConfig{}, armcompute.VirtualMachine{}, classifyAzureError(err)
		}
	}
	return RegionConfig{}, armcompute.VirtualMachine{}, fmt.Errorf("%w: azure VM %q not found in any configured region", ErrNotFound, vmName)
}

func (c *Client) findVMByInstanceID(ctx context.Context, instanceID string) (RegionConfig, armcompute.VirtualMachine, error) {
	prof, ok := c.topology.Profiles[instanceID]
	if !ok {
		return RegionConfig{}, armcompute.VirtualMachine{}, fmt.Errorf("%w: unknown instance slot %q", ErrInvalid, instanceID)
	}
	return c.findVM(ctx, prof.Name)
}

func resolveVMStatus(vm armcompute.VirtualMachine) string {
	if vm.Properties != nil {
		if vm.Properties.InstanceView != nil {
			for _, st := range vm.Properties.InstanceView.Statuses {
				if st == nil || st.Code == nil {
					continue
				}
				switch strings.ToLower(*st.Code) {
				case "powerstate/running":
					return "running"
				case "powerstate/stopped", "powerstate/deallocated":
					return "stopped"
				case "powerstate/starting":
					return "starting"
				case "powerstate/stopping", "powerstate/deallocating":
					return "stopping"
				}
			}
		}
		if vm.Properties.ProvisioningState != nil {
			switch strings.ToLower(*vm.Properties.ProvisioningState) {
			case "deleting":
				return "deleting"
			case "failed":
				return "failed"
			}
		}
	}
	return "stopped"
}

func vmConfigDigest(vm armcompute.VirtualMachine, region string) string {
	if d := tagValue(vm.Tags, tagConfigDigest); digestPattern.MatchString(d) {
		return d
	}
	vmSize := ""
	if vm.Properties != nil && vm.Properties.HardwareProfile != nil && vm.Properties.HardwareProfile.VMSize != nil {
		vmSize = string(*vm.Properties.HardwareProfile.VMSize)
	}
	return shortHexDigest(
		ptrStr(vm.ID),
		ptrStr(vm.Name),
		region,
		vmSize,
		tagValue(vm.Tags, tagReservationID),
		tagValue(vm.Tags, tagOperationID),
	)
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

func resourceNameFromID(id string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(id), "/")
	if trimmed == "" {
		return ""
	}
	idx := strings.LastIndex(trimmed, "/")
	if idx < 0 || idx == len(trimmed)-1 {
		return trimmed
	}
	return trimmed[idx+1:]
}
