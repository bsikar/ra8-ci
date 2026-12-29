// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"fmt"
	"sort"
	"time"
)

type hostSnapshot struct {
	host           HostConfig
	status         HostStatus
	activeVMs      int
	activeVCPUs    int
	activeMemoryMB int
	reachable      bool
	err            error
}

type poolUsage struct {
	hosts         map[string]hostSnapshot
	measuredVMs   map[string]bool
	snapGen       uint64
	scaleSetVMs   int
	scaleSetVCPUs int
	reachable     int
}

// measurePoolUsage probes every enabled host for drain state, free resources,
// and active managed VMs. Unreachable hosts are placed in cooldown and skipped
// so one offline desktop does not take down the rest of the Hyper-V pool.
func (c *Client) measurePoolUsage(ctx context.Context) (poolUsage, error) {
	snapGen := c.currentCommitGen()
	hosts := c.enabledHosts()
	usage := poolUsage{
		hosts:       make(map[string]hostSnapshot, len(hosts)),
		measuredVMs: make(map[string]bool),
		snapGen:     snapGen,
	}
	targetSS := c.targetScaleSet()
	var lastErr error

	for _, h := range hosts {
		snap := hostSnapshot{host: h}
		exec, err := c.executorFor(h)
		if err != nil {
			snap.err = err
			lastErr = err
			usage.hosts[h.Name] = snap
			continue
		}
		status, err := exec.ProbeHost(ctx, h)
		if err != nil {
			snap.err = err
			lastErr = err
			c.setCooldown(h.Name)
			usage.hosts[h.Name] = snap
			continue
		}
		vms, err := exec.ListManagedVMs(ctx, h)
		if err != nil {
			snap.err = err
			lastErr = err
			c.setCooldown(h.Name)
			usage.hosts[h.Name] = snap
			continue
		}
		snap.status = status
		snap.reachable = true
		usage.reachable++
		for i := range vms {
			vm := &vms[i]
			notes := vm.ParsedNotes()
			if !notes.IsManaged() {
				continue
			}
			if vm.Name != "" {
				usage.measuredVMs[vm.Name] = true
			}
			vcpus := vm.ProcessorCount
			if vcpus <= 0 {
				vcpus = c.cfg.Cores
			}
			memMB := vm.MemoryMB
			if memMB <= 0 {
				memMB = c.cfg.MemoryMB
			}
			snap.activeVMs++
			snap.activeVCPUs += vcpus
			snap.activeMemoryMB += memMB
			if targetSS == "" || notes.ScaleSet == targetSS {
				usage.scaleSetVMs++
				usage.scaleSetVCPUs += vcpus
			}
		}
		if status.Draining {
			c.setCooldown(h.Name)
		}
		usage.hosts[h.Name] = snap
	}

	if usage.reachable == 0 {
		if lastErr != nil {
			return usage, fmt.Errorf("%w: no Hyper-V hosts reachable: %v", ErrUnavailable, lastErr)
		}
		return usage, fmt.Errorf("%w: no enabled Hyper-V hosts available", ErrUnavailable)
	}
	return usage, nil
}

func hostUtilizationRatio(host HostConfig, usedVCPUs, usedMemMB int) float64 {
	cpuRatio := float64(usedVCPUs) / float64(host.MaxVCPUs)
	memRatio := float64(usedMemMB) / float64(host.MaxMemoryMB)
	if memRatio > cpuRatio {
		return memRatio
	}
	return cpuRatio
}

func hostHasHeadroom(snap hostSnapshot, pending pendingHostUsage, reqCores, reqMemoryMB int) bool {
	if !snap.reachable || snap.status.Draining {
		return false
	}
	h := snap.host
	if snap.activeVMs+pending.vms+1 > h.MaxConcurrentVMs {
		return false
	}
	if snap.activeVCPUs+pending.vcpus+reqCores > h.MaxVCPUs {
		return false
	}
	if snap.activeMemoryMB+pending.memoryMB+reqMemoryMB > h.MaxMemoryMB {
		return false
	}
	if snap.status.FreeMemoryMB < reqMemoryMB+pending.memoryMB {
		return false
	}
	if snap.status.FreeDiskGB < h.MaxDiskGB {
		return false
	}
	return true
}

func (c *Client) effectiveUsageLocked(usage poolUsage) (map[string]pendingHostUsage, int, int) {
	hostExtra := make(map[string]pendingHostUsage, len(usage.hosts))
	effVMs := usage.scaleSetVMs
	effVCPUs := usage.scaleSetVCPUs
	counted := make(map[string]bool, len(c.pendingTokens)+len(c.activeLocalVMs))

	for _, p := range c.pendingTokens {
		if p.vmName != "" && (usage.measuredVMs[p.vmName] || counted[p.vmName]) {
			continue
		}
		if p.vmName != "" {
			counted[p.vmName] = true
		}
		u := hostExtra[p.hostName]
		u.vms++
		u.vcpus += p.cores
		u.memoryMB += p.memoryMB
		hostExtra[p.hostName] = u
		effVMs++
		effVCPUs += p.cores
	}
	for name, rec := range c.activeLocalVMs {
		if usage.measuredVMs[name] {
			continue
		}
		if rec.gen <= usage.snapGen {
			delete(c.activeLocalVMs, name)
			continue
		}
		if counted[name] {
			continue
		}
		counted[name] = true
		u := hostExtra[rec.hostName]
		u.vms++
		u.vcpus += rec.cores
		u.memoryMB += rec.memoryMB
		hostExtra[rec.hostName] = u
		effVMs++
		effVCPUs += rec.cores
	}
	return hostExtra, effVMs, effVCPUs
}

func (c *Client) reserveNextCandidateHost(
	vmName string,
	usage poolUsage,
	reqCores int,
	reqMemoryMB int,
	tried map[string]bool,
	now time.Time,
	alreadyAttempted bool,
) (HostConfig, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if vmName != "" {
		for _, p := range c.pendingTokens {
			if p.vmName == vmName {
				return HostConfig{}, 0, fmt.Errorf("%w: VM %q already has a clone in progress", ErrConflict, vmName)
			}
		}
		if rec, ok := c.activeLocalVMs[vmName]; ok && rec.gen > usage.snapGen {
			return HostConfig{}, 0, fmt.Errorf("%w: VM %q was already provisioned concurrently", ErrConflict, vmName)
		}
	}

	hostExtra, effectiveVMs, effectiveTotalVCPUs := c.effectiveUsageLocked(usage)
	if !alreadyAttempted && c.cfg.MaxConcurrentVMs > 0 && effectiveVMs >= c.cfg.MaxConcurrentVMs {
		return HostConfig{}, 0, fmt.Errorf("%w: max_concurrent_vms (%d) reached (%d active)",
			ErrUnavailable, c.cfg.MaxConcurrentVMs, effectiveVMs)
	}
	if !alreadyAttempted && c.cfg.MaxTotalVCPUs > 0 && effectiveTotalVCPUs+reqCores > c.cfg.MaxTotalVCPUs {
		return HostConfig{}, 0, fmt.Errorf("%w: max_total_vcpus (%d) reached (%d active, need %d)",
			ErrUnavailable, c.cfg.MaxTotalVCPUs, effectiveTotalVCPUs, reqCores)
	}

	type candidate struct {
		host  HostConfig
		ratio float64
	}
	var candidates []candidate
	drainingCount := 0
	cooldownCount := 0
	enabled := c.enabledHosts()
	for _, h := range enabled {
		if tried[h.Name] {
			continue
		}
		snap, ok := usage.hosts[h.Name]
		if !ok || !snap.reachable {
			continue
		}
		if snap.status.Draining {
			drainingCount++
			continue
		}
		if c.inCooldownLocked(h.Name, now) {
			cooldownCount++
			continue
		}
		pending := hostExtra[h.Name]
		if !hostHasHeadroom(snap, pending, reqCores, reqMemoryMB) {
			continue
		}
		ratio := hostUtilizationRatio(h, snap.activeVCPUs+pending.vcpus, snap.activeMemoryMB+pending.memoryMB)
		candidates = append(candidates, candidate{host: h, ratio: ratio})
	}

	if len(candidates) == 0 {
		if alreadyAttempted {
			return HostConfig{}, 0, ErrQuotaExhausted
		}
		if drainingCount > 0 && drainingCount == usage.reachable {
			return HostConfig{}, 0, fmt.Errorf("%w (%w): all reachable Hyper-V hosts are draining",
				ErrUnavailable, ErrQuotaExhausted)
		}
		if cooldownCount > 0 && cooldownCount+drainingCount >= usage.reachable {
			return HostConfig{}, 0, fmt.Errorf("%w (%w): all reachable Hyper-V hosts are draining or in cooldown",
				ErrUnavailable, ErrQuotaExhausted)
		}
		return HostConfig{}, 0, fmt.Errorf("%w (%w): no Hyper-V host has available capacity for %d vCPU / %d MB",
			ErrUnavailable, ErrQuotaExhausted, reqCores, reqMemoryMB)
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].host.Priority != candidates[j].host.Priority {
			return candidates[i].host.Priority < candidates[j].host.Priority
		}
		if candidates[i].ratio != candidates[j].ratio {
			return candidates[i].ratio < candidates[j].ratio
		}
		return candidates[i].host.Name < candidates[j].host.Name
	})

	chosen := candidates[0].host
	c.nextPendingToken++
	token := c.nextPendingToken
	c.pendingTokens[token] = pendingHostReservation{
		vmName:   vmName,
		hostName: chosen.Name,
		cores:    reqCores,
		memoryMB: reqMemoryMB,
	}
	return chosen, token, nil
}

func (c *Client) releasePendingHost(token uint64) {
	c.mu.Lock()
	delete(c.pendingTokens, token)
	c.mu.Unlock()
}

// AvailableSlots reports how many additional runner VMs can currently be placed
// across healthy, non-draining, non-cooldown Hyper-V hosts within per-host and
// pool-wide VM, vCPU, RAM, and disk caps.
func (c *Client) AvailableSlots(ctx context.Context) (int, error) {
	if c == nil || ctx == nil {
		return 0, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	usage, err := c.measurePoolUsage(ctx)
	if err != nil {
		return 0, err
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()

	hostExtra, effectiveVMs, effectiveVCPUs := c.effectiveUsageLocked(usage)
	avail := 0
	for _, h := range c.enabledHosts() {
		snap, ok := usage.hosts[h.Name]
		if !ok || !snap.reachable || snap.status.Draining || c.inCooldownLocked(h.Name, now) {
			continue
		}
		if snap.status.FreeDiskGB < h.MaxDiskGB {
			continue
		}
		pending := hostExtra[h.Name]
		usedVMs := snap.activeVMs + pending.vms
		usedVCPUs := snap.activeVCPUs + pending.vcpus
		usedMem := snap.activeMemoryMB + pending.memoryMB
		freeMem := snap.status.FreeMemoryMB - pending.memoryMB

		for usedVMs+1 <= h.MaxConcurrentVMs &&
			usedVCPUs+c.cfg.Cores <= h.MaxVCPUs &&
			usedMem+c.cfg.MemoryMB <= h.MaxMemoryMB &&
			freeMem >= c.cfg.MemoryMB {
			if c.cfg.MaxConcurrentVMs > 0 && effectiveVMs+avail+1 > c.cfg.MaxConcurrentVMs {
				break
			}
			if c.cfg.MaxTotalVCPUs > 0 && effectiveVCPUs+c.cfg.Cores > c.cfg.MaxTotalVCPUs {
				break
			}
			usedVMs++
			usedVCPUs += c.cfg.Cores
			usedMem += c.cfg.MemoryMB
			freeMem -= c.cfg.MemoryMB
			effectiveVCPUs += c.cfg.Cores
			avail++
		}
	}
	return avail, nil
}
