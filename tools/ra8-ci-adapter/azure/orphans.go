// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"fmt"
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
// OS disks older than maxAge and deletes them.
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
				if !tagOlderThan(vm.Tags, now, maxAge) {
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
				if nic.Properties != nil && nic.Properties.VirtualMachine != nil && ptrStr(nic.Properties.VirtualMachine.ID) != "" {
					continue
				}
				if !tagOlderThan(nic.Tags, now, maxAge) {
					continue
				}
				if delErr := ignoreNotFound(c.network.DeleteNIC(ctx, r.ResourceGroup, ptrStr(nic.Name))); delErr != nil {
					errs = append(errs, fmt.Sprintf("%s delete NIC %s: %v", r.Location, ptrStr(nic.Name), delErr))
					continue
				}
				report.NICsDeleted++
				report.DeletedResources = append(report.DeletedResources, r.ResourceGroup+"/nic/"+ptrStr(nic.Name))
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
				if pip.Properties != nil && pip.Properties.IPConfiguration != nil && ptrStr(pip.Properties.IPConfiguration.ID) != "" {
					continue
				}
				if !tagOlderThan(pip.Tags, now, maxAge) {
					continue
				}
				if delErr := ignoreNotFound(c.network.DeletePublicIP(ctx, r.ResourceGroup, ptrStr(pip.Name))); delErr != nil {
					errs = append(errs, fmt.Sprintf("%s delete PIP %s: %v", r.Location, ptrStr(pip.Name), delErr))
					continue
				}
				report.PublicIPsDeleted++
				report.DeletedResources = append(report.DeletedResources, r.ResourceGroup+"/pip/"+ptrStr(pip.Name))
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
				if !diskOlderThan(d, now, maxAge) {
					continue
				}
				if delErr := ignoreNotFound(c.compute.DeleteDisk(ctx, r.ResourceGroup, ptrStr(d.Name))); delErr != nil {
					errs = append(errs, fmt.Sprintf("%s delete disk %s: %v", r.Location, ptrStr(d.Name), delErr))
					continue
				}
				report.DisksDeleted++
				report.DeletedResources = append(report.DeletedResources, r.ResourceGroup+"/disk/"+ptrStr(d.Name))
			}
		}
	}

	if len(errs) > 0 {
		return report, fmt.Errorf("%w: orphan reap errors: %s", ErrUnavailable, strings.Join(errs, "; "))
	}
	return report, nil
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

// isManagedOrRunnerOSDisk matches managed-by=ra8-ci disks and untagged
// implicitly created runner OS disks (for example 32 GiB managed OS disks on
// Standard_B4als_v2 where Azure Compute does not propagate VM tags onto the
// OS disk). Disks tagged by any other owner are never touched.
func (c *Client) isManagedOrRunnerOSDisk(d armcompute.Disk) bool {
	if isManagedTag(d.Tags) {
		return true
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

func tagOlderThan(tags map[string]*string, now time.Time, maxAge time.Duration) bool {
	raw := strings.TrimSpace(tagValue(tags, tagCreatedAt))
	if raw == "" {
		return true
	}
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			return true
		}
	}
	return now.Sub(ts) > maxAge
}
