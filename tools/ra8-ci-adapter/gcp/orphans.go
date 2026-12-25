// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"fmt"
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
// and unattached disks older than maxAge and deletes them.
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
				if !isManagedInstance(inst) {
					continue
				}
				createdAt := instanceCreatedAt(inst)
				if !timestampOlderThan(createdAt, now, maxAge) {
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
				if !isManagedDisk(d) || len(d.Users) > 0 {
					continue
				}
				createdAt := parseTimestamp(d.CreationTimestamp)
				if !timestampOlderThan(createdAt, now, maxAge) {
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

func timestampOlderThan(createdAt, now time.Time, maxAge time.Duration) bool {
	if createdAt.IsZero() {
		return true
	}
	return now.Sub(createdAt) > maxAge
}
