// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
)

// ReapReport summarizes Azure orphan cleanup across configured runner regions.
type ReapReport struct {
	VMsDeleted       int
	NICsDeleted      int
	PublicIPsDeleted int
	DisksDeleted     int
	DeletedResources []string
}

// ReapOrphans scans every configured Azure region resource group for
// managed-by=ra8-ci VMs, unattached NICs, unattached Public IPs, and unattached
// OS disks belonging to this controller's scale-set / NamePrefix that are older
// than maxAge, and deletes them. Resources with missing or unparseable
// creation timestamps are skipped fail-closed.
func (c *Client) ReapOrphans(ctx context.Context, maxAge time.Duration) (ReapReport, error) {
	if c == nil || ctx == nil || maxAge <= 0 {
		return ReapReport{}, fmt.Errorf("%w: ReapOrphans requires non-nil client, context, and positive maxAge", ErrInvalid)
	}
	now := c.now()
	var report ReapReport
	var errs []string

	for _, r := range c.cfg.Regions {
		vms, err := c.compute.ListVMs(ctx, r.ResourceGroup)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s list VMs: %v", r.Location, err))
		} else {
			liveManagedVMs := make(map[string]bool, len(vms))
			for _, vm := range vms {
				if !isManagedTag(vm.Tags) {
					continue
				}
				vmName := ptrStr(vm.Name)
				if !c.ownsOrphanVM(vmName, vm.Tags) {
					continue
				}
				if !tagOlderThan(vm.Tags, now, maxAge) {
					if tagCreatedAtTime(vm.Tags).IsZero() {
						log.Printf("azure orphan reaper: skipping VM %s/%s with missing or unparseable %s tag", r.ResourceGroup, vmName, tagCreatedAt)
					}
					if vmName != "" {
						liveManagedVMs[vmName] = true
					}
					continue
				}
				if delErr := c.destroyVMAndAttachments(ctx, r.ResourceGroup, vm); delErr != nil {
					errs = append(errs, fmt.Sprintf("%s delete VM %s: %v", r.Location, vmName, delErr))
					if vmName != "" {
						liveManagedVMs[vmName] = true
					}
					continue
				}
				vmSize := r.VMSize
				if vm.Properties != nil && vm.Properties.HardwareProfile != nil && vm.Properties.HardwareProfile.VMSize != nil {
					vmSize = string(*vm.Properties.HardwareProfile.VMSize)
				}
				_ = c.budget.RecordVMEnd(vmName, vmSize, tagCreatedAtTime(vm.Tags), now)
				c.clearVMRegion(vmName)
				report.VMsDeleted++
				report.DeletedResources = append(report.DeletedResources, r.ResourceGroup+"/vm/"+vmName)
			}
			// Reconcile any tracked active_vms in this region that disappeared
			// (e.g. Spot eviction or external deletion) so phantom spend stops.
			_, _ = c.budget.FinalizeAbsentVMsInRegion(r.Location, liveManagedVMs, 2*time.Minute, now)
		}

		nics, err := c.network.ListNICs(ctx, r.ResourceGroup)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s list NICs: %v", r.Location, err))
		} else {
			for _, nic := range nics {
				if !isManagedTag(nic.Tags) {
					continue
				}
				nicName := ptrStr(nic.Name)
				if !c.ownsOrphanAttachment(nicName, nic.Tags) {
					continue
				}
				if nic.Properties != nil && nic.Properties.VirtualMachine != nil && ptrStr(nic.Properties.VirtualMachine.ID) != "" {
					continue
				}
				if !tagOlderThan(nic.Tags, now, maxAge) {
					if tagCreatedAtTime(nic.Tags).IsZero() {
						log.Printf("azure orphan reaper: skipping NIC %s/%s with missing or unparseable %s tag", r.ResourceGroup, nicName, tagCreatedAt)
					}
					continue
				}
				if delErr := ignoreNotFound(c.network.DeleteNIC(ctx, r.ResourceGroup, nicName)); delErr != nil {
					errs = append(errs, fmt.Sprintf("%s delete NIC %s: %v", r.Location, nicName, delErr))
					continue
				}
				report.NICsDeleted++
				report.DeletedResources = append(report.DeletedResources, r.ResourceGroup+"/nic/"+nicName)
			}
		}

		pips, err := c.network.ListPublicIPs(ctx, r.ResourceGroup)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s list PIPs: %v", r.Location, err))
		} else {
			for _, pip := range pips {
				if !isManagedTag(pip.Tags) {
					continue
				}
				pipName := ptrStr(pip.Name)
				if !c.ownsOrphanAttachment(pipName, pip.Tags) {
					continue
				}
				if pip.Properties != nil && pip.Properties.IPConfiguration != nil && ptrStr(pip.Properties.IPConfiguration.ID) != "" {
					continue
				}
				if !tagOlderThan(pip.Tags, now, maxAge) {
					if tagCreatedAtTime(pip.Tags).IsZero() {
						log.Printf("azure orphan reaper: skipping PIP %s/%s with missing or unparseable %s tag", r.ResourceGroup, pipName, tagCreatedAt)
					}
					continue
				}
				if delErr := ignoreNotFound(c.network.DeletePublicIP(ctx, r.ResourceGroup, pipName)); delErr != nil {
					errs = append(errs, fmt.Sprintf("%s delete PIP %s: %v", r.Location, pipName, delErr))
					continue
				}
				report.PublicIPsDeleted++
				report.DeletedResources = append(report.DeletedResources, r.ResourceGroup+"/pip/"+pipName)
			}
		}

		disks, err := c.compute.ListDisks(ctx, r.ResourceGroup)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s list disks: %v", r.Location, err))
		} else {
			for _, d := range disks {
				if !c.isManagedOrRunnerOSDisk(d) {
					continue
				}
				if ptrStr(d.ManagedBy) != "" {
					continue
				}
				diskName := ptrStr(d.Name)
				if !diskOlderThan(d, now, maxAge) {
					if tagCreatedAtTime(d.Tags).IsZero() && (d.Properties == nil || d.Properties.TimeCreated == nil || d.Properties.TimeCreated.IsZero()) {
						log.Printf("azure orphan reaper: skipping disk %s/%s with missing or unparseable creation timestamp", r.ResourceGroup, diskName)
					}
					continue
				}
				if delErr := ignoreNotFound(c.compute.DeleteDisk(ctx, r.ResourceGroup, diskName)); delErr != nil {
					errs = append(errs, fmt.Sprintf("%s delete disk %s: %v", r.Location, diskName, delErr))
					continue
				}
				report.DisksDeleted++
				report.DeletedResources = append(report.DeletedResources, r.ResourceGroup+"/disk/"+diskName)
			}
		}
	}

	if len(errs) > 0 {
		return report, fmt.Errorf("%w: orphan reap errors: %s", ErrUnavailable, strings.Join(errs, "; "))
	}
	return report, nil
}

func (c *Client) matchesNamePrefixOrProfile(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, prof := range c.topology.Profiles {
		if prof.Name == "" {
			continue
		}
		pLower := strings.ToLower(prof.Name)
		if lower == pLower || strings.HasPrefix(lower, pLower+"-") {
			return true
		}
	}
	prefix := strings.ToLower(strings.TrimSpace(c.cfg.NamePrefix))
	return prefix != "" && strings.HasPrefix(lower, prefix)
}

func (c *Client) matchesProfileRunnerName(scaleSet string) bool {
	ss := strings.TrimSpace(scaleSet)
	if ss == "" {
		return false
	}
	for _, prof := range c.topology.Profiles {
		if prof.RunnerName != "" && strings.EqualFold(prof.RunnerName, ss) {
			return true
		}
	}
	return false
}

func (c *Client) ownsOrphanVM(name string, tags map[string]*string) bool {
	return c.ownsOrphanResource(name, tags, true)
}

func (c *Client) ownsOrphanAttachment(name string, tags map[string]*string) bool {
	customPrefix := strings.TrimSpace(c.cfg.NamePrefix) != "" &&
		!strings.EqualFold(strings.TrimSpace(c.cfg.NamePrefix), defaultNamePrefix)
	return c.ownsOrphanResource(name, tags, customPrefix)
}

func (c *Client) ownsOrphanResource(name string, tags map[string]*string, requireNamePrefixFallback bool) bool {
	targetSS := strings.TrimSpace(c.targetScaleSet())
	resSS := strings.TrimSpace(tagValue(tags, tagScaleSet))
	if targetSS != "" {
		if resSS != "" {
			return resSS == targetSS
		}
		if requireNamePrefixFallback {
			return c.matchesNamePrefixOrProfile(name)
		}
		return true
	}
	if resSS != "" {
		return c.matchesProfileRunnerName(resSS)
	}
	if requireNamePrefixFallback {
		return c.matchesNamePrefixOrProfile(name)
	}
	return true
}

func tagCreatedAtTime(tags map[string]*string) time.Time {
	raw := strings.TrimSpace(tagValue(tags, tagCreatedAt))
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

// isManagedOrRunnerOSDisk matches managed-by=ra8-ci disks belonging to this
// controller's scale-set / NamePrefix and untagged implicitly created runner OS
// disks (for example 32 GiB managed OS disks on Standard_B4als_v2 where Azure
// Compute does not propagate VM tags onto the OS disk). Disks tagged by any
// other owner or scale-set are never touched.
func (c *Client) isManagedOrRunnerOSDisk(d armcompute.Disk) bool {
	if isManagedTag(d.Tags) {
		return c.ownsOrphanAttachment(ptrStr(d.Name), d.Tags)
	}
	if tagValue(d.Tags, tagManagedBy) != "" {
		return false
	}
	name := ptrStr(d.Name)
	if !strings.HasSuffix(name, "-osdisk") {
		return false
	}
	for _, prof := range c.topology.Profiles {
		if prof.Name != "" && name == prof.Name+"-osdisk" {
			return true
		}
	}
	prefix := strings.ToLower(strings.TrimSpace(c.cfg.NamePrefix))
	return prefix != "" && strings.HasPrefix(strings.ToLower(name), prefix)
}

func diskOlderThan(d armcompute.Disk, now time.Time, maxAge time.Duration) bool {
	if ts := tagCreatedAtTime(d.Tags); !ts.IsZero() {
		return now.Sub(ts) > maxAge
	}
	if d.Properties != nil && d.Properties.TimeCreated != nil && !d.Properties.TimeCreated.IsZero() {
		return now.Sub(d.Properties.TimeCreated.UTC()) > maxAge
	}
	return tagOlderThan(d.Tags, now, maxAge)
}

// tagOlderThan fails closed: missing or unparseable created-at tags are never
// treated as expired so freshly created or partially tagged VMs are not deleted.
func tagOlderThan(tags map[string]*string, now time.Time, maxAge time.Duration) bool {
	ts := tagCreatedAtTime(tags)
	if ts.IsZero() {
		return false
	}
	return now.Sub(ts) > maxAge
}
