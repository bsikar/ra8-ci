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
	scaleSetVMs   int
	scaleSetVCPUs int
	reachable     int
}

// measurePoolUsage probes every enabled host for drain state, free resources,
// and active managed VMs. Unreachable hosts are placed in cooldown and skipped
// so one offline desktop does not take down the rest of the Hyper-V pool.
func (c *Client) measurePoolUsage(ctx context.Context) (poolUsage, error) {
	hosts := c.enabledHosts()
	usage := poolUsage{
		hosts: make(map[string]hostSnapshot, len(hosts)),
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

func (c *Client) reserveNextCandidateHost(
	usage poolUsage,
	reqCores int,
	reqMemoryMB int,
	tried map[string]bool,
	now time.Time,
	alreadyAttempted bool,
) (HostConfig, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	effectiveVMs := usage.scaleSetVMs + c.pendingVMs
	if !alreadyAttempted && c.cfg.MaxConcurrentVMs > 0 && effectiveVMs >= c.cfg.MaxConcurrentVMs {
		return HostConfig{}, fmt.Errorf("%w: max_concurrent_vms (%d) reached (%d active)",
			ErrUnavailable, c.cfg.MaxConcurrentVMs, effectiveVMs)
	}
	effectiveTotalVCPUs := usage.scaleSetVCPUs + c.pendingVCPUs
	if !alreadyAttempted && c.cfg.MaxTotalVCPUs > 0 && effectiveTotalVCPUs+reqCores > c.cfg.MaxTotalVCPUs {
		return HostConfig{}, fmt.Errorf("%w: max_total_vcpus (%d) reached (%d active, need %d)",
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
		pending := c.pendingHost[h.Name]
		if !hostHasHeadroom(snap, pending, reqCores, reqMemoryMB) {
			continue
		}
		ratio := hostUtilizationRatio(h, snap.activeVCPUs+pending.vcpus, snap.activeMemoryMB+pending.memoryMB)
		candidates = append(candidates, candidate{host: h, ratio: ratio})
	}

	if len(candidates) == 0 {
		if alreadyAttempted {
			return HostConfig{}, ErrQuotaExhausted
		}
		if drainingCount > 0 && drainingCount == usage.reachable {
			return HostConfig{}, fmt.Errorf("%w (%w): all reachable Hyper-V hosts are draining",
				ErrUnavailable, ErrQuotaExhausted)
		}
		if cooldownCount > 0 && cooldownCount+drainingCount >= usage.reachable {
			return HostConfig{}, fmt.Errorf("%w (%w): all reachable Hyper-V hosts are draining or in cooldown",
				ErrUnavailable, ErrQuotaExhausted)
		}
		return HostConfig{}, fmt.Errorf("%w (%w): no Hyper-V host has available capacity for %d vCPU / %d MB",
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
	p := c.pendingHost[chosen.Name]
	p.vms++
	p.vcpus += reqCores
	p.memoryMB += reqMemoryMB
	c.pendingHost[chosen.Name] = p
	c.pendingVMs++
	c.pendingVCPUs += reqCores
	return chosen, nil
}

func (c *Client) releasePendingHost(host HostConfig, reqCores, reqMemoryMB int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pendingHost[host.Name]
	if p.vms > 0 {
		p.vms--
	}
	if p.vcpus <= reqCores {
		p.vcpus = 0
	} else {
		p.vcpus -= reqCores
	}
	if p.memoryMB <= reqMemoryMB {
		p.memoryMB = 0
	} else {
		p.memoryMB -= reqMemoryMB
	}
	if p.vms == 0 && p.vcpus == 0 && p.memoryMB == 0 {
		delete(c.pendingHost, host.Name)
	} else {
		c.pendingHost[host.Name] = p
	}
	if c.pendingVMs > 0 {
		c.pendingVMs--
	}
	if c.pendingVCPUs <= reqCores {
		c.pendingVCPUs = 0
	} else {
		c.pendingVCPUs -= reqCores
	}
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

	effectiveVMs := usage.scaleSetVMs + c.pendingVMs
	effectiveVCPUs := usage.scaleSetVCPUs + c.pendingVCPUs
	avail := 0
	for _, h := range c.enabledHosts() {
		snap, ok := usage.hosts[h.Name]
		if !ok || !snap.reachable || snap.status.Draining || c.inCooldownLocked(h.Name, now) {
			continue
		}
		if snap.status.FreeDiskGB < h.MaxDiskGB {
			continue
		}
		pending := c.pendingHost[h.Name]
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
