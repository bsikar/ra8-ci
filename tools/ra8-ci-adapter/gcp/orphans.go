// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"google.golang.org/api/compute/v1"
)

// ReapReport summarizes GCP orphan cleanup across configured runner zones.
type ReapReport struct {
	InstancesDeleted int
	DisksDeleted     int
	DeletedResources []string
}

// ReapOrphans scans configured GCP zones for managed-by=ra8-ci instances
// and unattached disks belonging to this controller's scale-set / NamePrefix
// older than maxAge and deletes them. Resources with missing or unparseable
// creation timestamps are skipped fail-closed.
func (c *Client) ReapOrphans(ctx context.Context, maxAge time.Duration) (ReapReport, error) {
	if c == nil || ctx == nil || maxAge <= 0 {
		return ReapReport{}, fmt.Errorf("%w: ReapOrphans requires non-nil client, context, and positive maxAge", ErrInvalid)
	}
	now := c.now()
	var report ReapReport
	var errs []string
	filter := fmt.Sprintf("labels.%s = %s", labelManagedBy, labelManagedByVal)

	for _, zone := range c.cfg.Zones {
		insts, err := c.compute.ListInstances(ctx, c.cfg.ProjectID, zone, filter)
		if err != nil {
			if isBillingDisabledError(err) {
				c.markBillingDisabled()
				return report, nil
			}
			errs = append(errs, fmt.Sprintf("%s list instances: %v", zone, err))
		} else {
			for _, inst := range insts {
				if !isManagedInstance(inst) || !c.ownsOrphanInstance(inst) {
					continue
				}
				createdAt := instanceCreatedAt(inst)
				if !timestampOlderThan(createdAt, now, maxAge) {
					if createdAt.IsZero() {
						log.Printf("gcp orphan reaper: skipping instance %s/%s with missing or unparseable creation timestamp", zone, inst.Name)
					}
					continue
				}
				if delErr := c.destroyInstanceAndDisks(ctx, zone, inst); delErr != nil {
					if isBillingDisabledError(delErr) {
						c.markBillingDisabled()
						return report, nil
					}
					errs = append(errs, fmt.Sprintf("%s delete instance %s: %v", zone, inst.Name, delErr))
					continue
				}
				mt := c.cfg.MachineType
				if inst.MachineType != "" {
					parts := strings.Split(inst.MachineType, "/")
					mt = parts[len(parts)-1]
				}
				_ = c.budget.RecordVMEnd(inst.Name, mt, createdAt, now)
				c.clearVMZone(inst.Name)
				report.InstancesDeleted++
				report.DeletedResources = append(report.DeletedResources, zone+"/instance/"+inst.Name)
			}
		}

		disks, err := c.compute.ListDisks(ctx, c.cfg.ProjectID, zone, filter)
		if err != nil {
			if isBillingDisabledError(err) {
				c.markBillingDisabled()
				return report, nil
			}
			errs = append(errs, fmt.Sprintf("%s list disks: %v", zone, err))
		} else {
			for _, d := range disks {
				if !isManagedDisk(d) || len(d.Users) > 0 || !c.ownsOrphanDisk(d) {
					continue
				}
				createdAt := parseTimestamp(d.CreationTimestamp)
				if !timestampOlderThan(createdAt, now, maxAge) {
					if createdAt.IsZero() {
						log.Printf("gcp orphan reaper: skipping disk %s/%s with missing or unparseable creation timestamp", zone, d.Name)
					}
					continue
				}
				op, delErr := c.compute.DeleteDisk(ctx, c.cfg.ProjectID, zone, d.Name)
				if delErr != nil && !isNotFoundError(delErr) {
					if isBillingDisabledError(delErr) {
						c.markBillingDisabled()
						return report, nil
					}
					errs = append(errs, fmt.Sprintf("%s delete disk %s: %v", zone, d.Name, delErr))
					continue
				}
				if delErr == nil && op != nil && op.Name != "" {
					if waitErr := c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name); waitErr != nil && !isNotFoundError(waitErr) {
						if isBillingDisabledError(waitErr) {
							c.markBillingDisabled()
							return report, nil
						}
						errs = append(errs, fmt.Sprintf("%s wait delete disk %s: %v", zone, d.Name, waitErr))
						continue
					}
				}
				report.DisksDeleted++
				report.DeletedResources = append(report.DeletedResources, zone+"/disk/"+d.Name)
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
		if prof.RunnerName == "" {
			continue
		}
		if strings.EqualFold(prof.RunnerName, ss) || strings.EqualFold(sanitizeLabelValue(prof.RunnerName), ss) {
			return true
		}
	}
	return false
}

func (c *Client) ownsOrphanInstance(inst *compute.Instance) bool {
	if inst == nil {
		return false
	}
	resSS := strings.TrimSpace(metadataValue(inst.Metadata, metaScaleSet))
	if resSS == "" {
		resSS = strings.TrimSpace(labelValue(inst.Labels, labelScaleSet))
	}
	return c.ownsOrphanResource(inst.Name, resSS, true)
}

func (c *Client) ownsOrphanDisk(d *compute.Disk) bool {
	if d == nil {
		return false
	}
	resSS := strings.TrimSpace(labelValue(d.Labels, labelScaleSet))
	customPrefix := strings.TrimSpace(c.cfg.NamePrefix) != "" &&
		!strings.EqualFold(strings.TrimSpace(c.cfg.NamePrefix), defaultNamePrefix)
	return c.ownsOrphanResource(d.Name, resSS, customPrefix)
}

func (c *Client) ownsOrphanResource(name, resSS string, requireNamePrefixFallback bool) bool {
	targetSS := strings.TrimSpace(c.targetScaleSet())
	if targetSS != "" {
		if resSS != "" {
			return resSS == targetSS || resSS == sanitizeLabelValue(targetSS)
		}
		return c.matchesNamePrefixOrProfile(name)
	}
	if resSS != "" {
		return c.matchesProfileRunnerName(resSS)
	}
	if requireNamePrefixFallback {
		return c.matchesNamePrefixOrProfile(name)
	}
	return true
}

func metadataCreatedAtTime(meta *compute.Metadata) time.Time {
	return parseTimestamp(metadataValue(meta, metaCreatedAt))
}

func instanceCreatedAt(inst *compute.Instance) time.Time {
	if inst == nil {
		return time.Time{}
	}
	if ts := metadataCreatedAtTime(inst.Metadata); !ts.IsZero() {
		return ts
	}
	return parseTimestamp(inst.CreationTimestamp)
}

func parseTimestamp(raw string) time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

// timestampOlderThan fails closed: missing or unparseable timestamps (zero
// time) are never treated as expired.
func timestampOlderThan(createdAt, now time.Time, maxAge time.Duration) bool {
	if createdAt.IsZero() {
		return false
	}
	return now.Sub(createdAt) > maxAge
}
