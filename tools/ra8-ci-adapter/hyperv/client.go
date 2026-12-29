// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// Re-export engine scaleset sentinels for package callers and tests.
var (
	ErrInvalid        = scaleset.ErrInvalid
	ErrDenied         = scaleset.ErrDenied
	ErrNotFound       = scaleset.ErrNotFound
	ErrConflict       = scaleset.ErrConflict
	ErrUnavailable    = scaleset.ErrUnavailable
	ErrSettling       = scaleset.ErrSettling
	ErrUnknownOutcome = scaleset.ErrUnknownOutcome
	ErrProtocol       = scaleset.ErrProtocol
	ErrQuotaExhausted = labsupply.ErrQuotaExhausted
)

var (
	digestPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	idPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

const (
	defaultIPPollInterval = 2 * time.Second
	defaultIPPollTimeout  = 90 * time.Second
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

type pendingHostUsage struct {
	vms      int
	vcpus    int
	memoryMB int
}

type pendingHostReservation struct {
	vmName   string
	hostName string
	cores    int
	memoryMB int
}

type localVMUsage struct {
	hostName string
	cores    int
	memoryMB int
	gen      uint64
}

// Client implements scaleset.Controller, multi-host placement with desktop
// drain preemption, and orphan/job_id reaping for Windows Hyper-V pools.
type Client struct {
	cfg             ProviderConfig
	topology        labsupply.ResolvedTopology
	executors       map[string]HostExecutor
	sshKeys         *reservationSSHKeyStore
	now             func() time.Time
	ipPollInterval  time.Duration
	ipPollTimeout   time.Duration
	rollbackTimeout time.Duration
	openTunnel      func(ctx context.Context, host HostConfig, guestIP string, guestPort int) (int, func(), error)

	mu               sync.Mutex
	hostCooldown     map[string]time.Time
	vmHost           map[string]string
	commitGen        uint64
	nextPendingToken uint64
	pendingTokens    map[uint64]pendingHostReservation
	activeLocalVMs   map[string]localVMUsage
}

var _ scaleset.Controller = (*Client)(nil)

// New constructs a Hyper-V Controller using the supplied executor factory.
func New(cfg ProviderConfig, topology labsupply.ResolvedTopology, factory ExecutorFactory, sshKeys *reservationSSHKeyStore) (*Client, error) {
	if err := validateAndNormalizeConfig(&cfg); err != nil {
		return nil, err
	}
	if factory == nil {
		factory = defaultExecutorFactory
	}
	executors := make(map[string]HostExecutor, len(cfg.Hosts))
	for _, h := range cfg.Hosts {
		if h.Disabled {
			continue
		}
		exec, err := factory(h)
		if err != nil {
			return nil, fmt.Errorf("create executor for host %q: %w", h.Name, err)
		}
		if exec == nil {
			return nil, fmt.Errorf("%w: nil executor returned for host %q", ErrInvalid, h.Name)
		}
		executors[h.Name] = exec
	}
	if sshKeys == nil {
		sshKeys = newReservationSSHKeyStore()
	}
	return &Client{
		cfg:            cfg,
		topology:       topology,
		executors:      executors,
		sshKeys:        sshKeys,
		now:            func() time.Time { return time.Now().UTC() },
		ipPollInterval: defaultIPPollInterval,
		ipPollTimeout:  defaultIPPollTimeout,
		hostCooldown:   make(map[string]time.Time),
		vmHost:         make(map[string]string),
		pendingTokens:  make(map[uint64]pendingHostReservation),
		activeLocalVMs: make(map[string]localVMUsage),
	}, nil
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
	return err != nil && errors.Is(err, ErrNotFound)
}

func (c *Client) targetScaleSet() string {
	if c.cfg.ScaleSet != "" {
		return c.cfg.ScaleSet
	}
	return c.cfg.Labels["scale-set"]
}

func (c *Client) enabledHosts() []HostConfig {
	out := make([]HostConfig, 0, len(c.cfg.Hosts))
	for _, h := range c.cfg.Hosts {
		if h.Disabled {
			continue
		}
		if c.cfg.TrustedOnly && HostRole(h.Role) == RolePeer {
			continue
		}
		out = append(out, h)
	}
	return out
}

func (c *Client) hostByName(name string) (HostConfig, bool) {
	for _, h := range c.cfg.Hosts {
		if !h.Disabled && h.Name == name {
			return h, true
		}
	}
	return HostConfig{}, false
}

func (c *Client) executorFor(host HostConfig) (HostExecutor, error) {
	exec, ok := c.executors[host.Name]
	if !ok || exec == nil {
		return nil, fmt.Errorf("%w: no executor registered for host %q", ErrUnavailable, host.Name)
	}
	return exec, nil
}

func (c *Client) setVMHost(vmName, hostName string) {
	if vmName == "" || hostName == "" {
		return
	}
	c.mu.Lock()
	c.vmHost[vmName] = hostName
	c.mu.Unlock()
}

func (c *Client) clearVMHost(vmName string) {
	c.mu.Lock()
	delete(c.vmHost, vmName)
	delete(c.activeLocalVMs, vmName)
	c.mu.Unlock()
}

func (c *Client) currentCommitGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.commitGen
}

func (c *Client) commitPendingHost(token uint64, vmName, hostName string, cores, memoryMB int) {
	c.mu.Lock()
	delete(c.pendingTokens, token)
	c.vmHost[vmName] = hostName
	c.commitGen++
	c.activeLocalVMs[vmName] = localVMUsage{
		hostName: hostName,
		cores:    cores,
		memoryMB: memoryMB,
		gen:      c.commitGen,
	}
	c.mu.Unlock()
}

func (c *Client) rollbackTimeoutDuration() time.Duration {
	if c.rollbackTimeout > 0 {
		return c.rollbackTimeout
	}
	if opTimeout := c.cfg.operationTimeout(); opTimeout > 0 && opTimeout < 2*time.Minute {
		return opTimeout
	}
	return 2 * time.Minute
}

func (c *Client) getVMHost(vmName string) (HostConfig, bool) {
	c.mu.Lock()
	hostName := c.vmHost[vmName]
	c.mu.Unlock()
	if hostName == "" {
		return HostConfig{}, false
	}
	return c.hostByName(hostName)
}

func (c *Client) setCooldown(hostName string) {
	d := c.cfg.cooldownDuration()
	if d <= 0 {
		return
	}
	c.mu.Lock()
	c.hostCooldown[hostName] = c.now().Add(d)
	c.mu.Unlock()
}

func (c *Client) inCooldownLocked(hostName string, now time.Time) bool {
	until, ok := c.hostCooldown[hostName]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(c.hostCooldown, hostName)
		return false
	}
	return true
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

func (c *Client) findVM(ctx context.Context, vmName string) (HostConfig, HostVM, error) {
	if cached, ok := c.getVMHost(vmName); ok {
		exec, execErr := c.executorFor(cached)
		if execErr == nil {
			vm, err := exec.GetVM(ctx, cached, vmName)
			if err == nil {
				return cached, vm, nil
			}
			if isNotFoundError(err) {
				c.clearVMHost(vmName)
			} else if !errors.Is(err, ErrUnavailable) {
				return HostConfig{}, HostVM{}, err
			}
		}
	}
	reachable := 0
	var lastUnavailableErr error
	for _, h := range c.enabledHosts() {
		exec, execErr := c.executorFor(h)
		if execErr != nil {
			lastUnavailableErr = execErr
			continue
		}
		vm, err := exec.GetVM(ctx, h, vmName)
		if err == nil {
			c.setVMHost(vmName, h.Name)
			return h, vm, nil
		}
		if isNotFoundError(err) {
			reachable++
			continue
		}
		if errors.Is(err, ErrUnavailable) {
			c.setCooldown(h.Name)
			lastUnavailableErr = err
			continue
		}
		return HostConfig{}, HostVM{}, err
	}
	if reachable == 0 && lastUnavailableErr != nil {
		return HostConfig{}, HostVM{}, lastUnavailableErr
	}
	return HostConfig{}, HostVM{}, fmt.Errorf("%w: Hyper-V VM %q not found on any reachable host", ErrNotFound, vmName)
}

func (c *Client) findVMByInstanceID(ctx context.Context, instanceID string) (HostConfig, HostVM, error) {
	prof, ok := c.topology.Profiles[instanceID]
	if !ok {
		return HostConfig{}, HostVM{}, fmt.Errorf("%w: unknown instance slot %q", ErrInvalid, instanceID)
	}
	return c.findVM(ctx, prof.Name)
}

func checkManagedNotes(vm *HostVM, identity scaleset.Identity) (*VMNotes, error) {
	notes := vm.ParsedNotes()
	if !notes.IsManaged() {
		return nil, fmt.Errorf("%w: VM %q lacks managed_by=%q metadata", ErrConflict, vm.Name, managedByValue)
	}
	if identity.ReservationID != "" && notes.ReservationID != "" && notes.ReservationID != identity.ReservationID {
		return nil, fmt.Errorf("%w: VM reservation_id %q differs from %q", ErrConflict, notes.ReservationID, identity.ReservationID)
	}
	if identity.CreationOperationID != "" && notes.CreationOperationID != "" && notes.CreationOperationID != identity.CreationOperationID {
		return nil, fmt.Errorf("%w: VM creation_operation_id %q differs from %q", ErrConflict, notes.CreationOperationID, identity.CreationOperationID)
	}
	return notes, nil
}

func (c *Client) toScalesetVM(identity scaleset.Identity, host HostConfig, vm HostVM) scaleset.VM {
	notes := vm.ParsedNotes()
	outID := identity
	if outID.Location == "" {
		outID.Location = c.topology.Location
	}
	if outID.Scope == "" {
		outID.Scope = c.topology.Scope
	}
	if outID.Storage == "" {
		outID.Storage = c.topology.Storage
	}
	if notes != nil {
		if outID.ReservationID == "" {
			outID.ReservationID = notes.ReservationID
		}
		if outID.CreationOperationID == "" {
			outID.CreationOperationID = notes.CreationOperationID
		}
		if outID.RunID == "" {
			outID.RunID = notes.RunID
		}
	}
	digest := ""
	if notes != nil && digestPattern.MatchString(notes.ConfigDigest) {
		digest = notes.ConfigDigest
	} else {
		digest = shortHexDigest(vm.Name, host.Name, outID.ReservationID, outID.CreationOperationID)
	}
	return scaleset.VM{
		Identity:     outID,
		Status:       vm.NormalizedState(),
		ConfigDigest: digest,
		Protected:    false,
		Locked:       false,
	}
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

func artifactsForVM(host HostConfig, vmName string) VMArtifacts {
	return VMArtifacts{
		DiffVHDPath: host.VHDDir + `\` + vmName + ".vhdx",
		SeedISOPath: host.SeedDir + `\` + vmName + "-seed.iso",
		VMDir:       host.VMDir + `\` + vmName,
	}
}
