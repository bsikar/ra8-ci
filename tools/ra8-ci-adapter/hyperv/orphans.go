// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ReapReport summarizes Hyper-V orphan or cancelled-job cleanup across hosts.
type ReapReport struct {
	VMsDeleted       int
	VHDsDeleted      int
	SeedISOsDeleted  int
	VMDirsDeleted    int
	DeletedResources []string
}

// ReapOrphans scans all enabled Hyper-V hosts for ra8-ci-managed VMs and
// unattached differencing VHDX / seed ISO files older than maxAge and deletes
// them. Unmanaged VMs and parent template VHDX files are never touched.
func (c *Client) ReapOrphans(ctx context.Context, maxAge time.Duration) (ReapReport, error) {
	if c == nil || ctx == nil || maxAge <= 0 {
		return ReapReport{}, fmt.Errorf("%w: ReapOrphans requires non-nil client, context, and positive maxAge", ErrInvalid)
	}
	now := c.now()
	var report ReapReport
	var errs []string

	for _, h := range c.enabledHosts() {
		exec, err := c.executorFor(h)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s executor: %v", h.Name, err))
			continue
		}

		activeFiles := make(map[string]bool)
		activeVMDirs := make(map[string]bool)
		vms, err := exec.ListManagedVMs(ctx, h)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s list VMs: %v", h.Name, err))
			// Never reap unattached VHDX/ISO/VMDir artifacts when VM enumeration failed,
			// since we cannot prove which files are attached to active VMs.
			continue
		}
		for i := range vms {
			vm := &vms[i]
			recordActiveFiles(activeFiles, vm)
			vmArtifacts := artifactsForVM(h, vm.Name)
			activeVMDirs[strings.ToLower(strings.TrimRight(vmArtifacts.VMDir, `\`))] = true
			notes := vm.ParsedNotes()
			if !notes.IsManaged() {
				continue
			}
			if !notesOlderThan(notes, now, maxAge) {
				continue
			}
			if vm.NormalizedState() == "running" {
				if _, stopErr := exec.StopVM(ctx, h, vm.Name, true); stopErr != nil && !isNotFoundError(stopErr) {
					errs = append(errs, fmt.Sprintf("%s stop VM %s: %v", h.Name, vm.Name, stopErr))
					continue
				}
			}
			if delErr := exec.DestroyVM(ctx, h, vm.Name, vmArtifacts); delErr != nil && !isNotFoundError(delErr) {
				errs = append(errs, fmt.Sprintf("%s destroy VM %s: %v", h.Name, vm.Name, delErr))
				continue
			}
			delete(activeFiles, strings.ToLower(vmArtifacts.DiffVHDPath))
			delete(activeFiles, strings.ToLower(vmArtifacts.SeedISOPath))
			delete(activeVMDirs, strings.ToLower(strings.TrimRight(vmArtifacts.VMDir, `\`)))
			c.clearVMHost(vm.Name)
			if notes.ReservationID != "" {
				c.sshKeys.Delete(notes.ReservationID)
			}
			report.VMsDeleted++
			report.DeletedResources = append(report.DeletedResources, h.Name+"/vm/"+vm.Name)
		}

		orphans, err := exec.ListOrphanVHDs(ctx, h)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s list orphan files: %v", h.Name, err))
		} else {
			templateLower := strings.ToLower(strings.TrimSpace(h.TemplatePath))
			prefixLower := strings.ToLower(c.cfg.NamePrefix)
			for _, f := range orphans {
				trimmedPath := strings.TrimRight(strings.TrimSpace(f.Path), `\`)
				pathLower := strings.ToLower(trimmedPath)
				if pathLower == "" || pathLower == templateLower || activeFiles[pathLower] || activeVMDirs[pathLower] {
					continue
				}
				base := windowsBaseName(pathLower)
				if !strings.HasPrefix(base, prefixLower) {
					continue
				}
				isVHD := !f.IsDir && strings.HasSuffix(base, ".vhdx")
				isISO := !f.IsDir && strings.HasSuffix(base, "-seed.iso")
				isVMDir := h.VMDir != "" && isStrictChildWindowsPath(trimmedPath, h.VMDir) && (f.IsDir || (!isVHD && !isISO))
				if !isVHD && !isISO && !isVMDir {
					continue
				}
				if !f.ModifiedAt.IsZero() && now.Sub(f.ModifiedAt) <= maxAge {
					continue
				}
				if delErr := exec.RemoveFile(ctx, h, f.Path); delErr != nil && !isNotFoundError(delErr) {
					errs = append(errs, fmt.Sprintf("%s delete file %s: %v", h.Name, f.Path, delErr))
					continue
				}
				if isVHD {
					report.VHDsDeleted++
					report.DeletedResources = append(report.DeletedResources, h.Name+"/file/"+f.Path)
				} else if isISO {
					report.SeedISOsDeleted++
					report.DeletedResources = append(report.DeletedResources, h.Name+"/file/"+f.Path)
				} else {
					report.VMDirsDeleted++
					report.DeletedResources = append(report.DeletedResources, h.Name+"/vmdir/"+f.Path)
				}
			}
		}
	}

	if len(errs) > 0 {
		return report, fmt.Errorf("%w: orphan reap errors: %s", ErrUnavailable, strings.Join(errs, "; "))
	}
	return report, nil
}

// ReapByJobID immediately stops and destroys any ra8-ci-managed Hyper-V VM
// across all enabled hosts whose VM.Notes job_id matches jobID (mid-provision
// and cancelled-job reaping).
func (c *Client) ReapByJobID(ctx context.Context, jobID string) (ReapReport, error) {
	trimmedJobID := strings.TrimSpace(jobID)
	if c == nil || ctx == nil || trimmedJobID == "" {
		return ReapReport{}, fmt.Errorf("%w: ReapByJobID requires non-nil client, context, and non-empty jobID", ErrInvalid)
	}
	targetSS := c.targetScaleSet()
	var report ReapReport
	var errs []string

	for _, h := range c.enabledHosts() {
		exec, err := c.executorFor(h)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s executor: %v", h.Name, err))
			continue
		}
		vms, err := exec.ListManagedVMs(ctx, h)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s list VMs: %v", h.Name, err))
			continue
		}
		for i := range vms {
			vm := &vms[i]
			notes := vm.ParsedNotes()
			if !notes.IsManaged() {
				continue
			}
			if strings.TrimSpace(notes.JobID) != trimmedJobID {
				continue
			}
			if targetSS != "" && notes.ScaleSet != "" && notes.ScaleSet != targetSS {
				continue
			}
			if vm.NormalizedState() == "running" {
				if _, stopErr := exec.StopVM(ctx, h, vm.Name, true); stopErr != nil && !isNotFoundError(stopErr) {
					errs = append(errs, fmt.Sprintf("%s stop VM %s: %v", h.Name, vm.Name, stopErr))
					continue
				}
			}
			artifacts := artifactsForVM(h, vm.Name)
			if delErr := exec.DestroyVM(ctx, h, vm.Name, artifacts); delErr != nil && !isNotFoundError(delErr) {
				errs = append(errs, fmt.Sprintf("%s destroy VM %s: %v", h.Name, vm.Name, delErr))
				continue
			}
			c.clearVMHost(vm.Name)
			if notes.ReservationID != "" {
				c.sshKeys.Delete(notes.ReservationID)
			}
			report.VMsDeleted++
			report.DeletedResources = append(report.DeletedResources, h.Name+"/vm/"+vm.Name)
		}
	}

	if len(errs) > 0 {
		return report, fmt.Errorf("%w: job_id %s reap errors: %s", ErrUnavailable, trimmedJobID, strings.Join(errs, "; "))
	}
	return report, nil
}

func recordActiveFiles(active map[string]bool, vm *HostVM) {
	for _, p := range vm.VHDPaths {
		if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
			active[trimmed] = true
		}
	}
	for _, p := range vm.DVDPaths {
		if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
			active[trimmed] = true
		}
	}
}

func notesOlderThan(notes *VMNotes, now time.Time, maxAge time.Duration) bool {
	ts, ok := notes.CreatedTime()
	if !ok {
		return true
	}
	return now.Sub(ts) > maxAge
}

func windowsBaseName(path string) string {
	idx := strings.LastIndexAny(path, `\/`)
	if idx < 0 {
		return path
	}
	return path[idx+1:]
}
