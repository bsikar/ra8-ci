// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/cloudbilling/v1"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

const pollFrequency = 3 * time.Second

// ProjectBillingInfo captures project-level Cloud Billing association state.
type ProjectBillingInfo struct {
	ProjectID          string
	BillingAccountName string
	BillingEnabled     bool
}

// ComputeAPI abstracts Google Compute Engine operations for deterministic testing.
type ComputeAPI interface {
	GetImage(ctx context.Context, project, image string) (*compute.Image, error)
	GetImageFromFamily(ctx context.Context, project, family string) (*compute.Image, error)
	GetNetwork(ctx context.Context, project, network string) (*compute.Network, error)
	GetSubnetwork(ctx context.Context, project, region, subnetwork string) (*compute.Subnetwork, error)
	GetInstance(ctx context.Context, project, zone, name string) (*compute.Instance, error)
	ListInstances(ctx context.Context, project, zone, filter string) ([]*compute.Instance, error)
	InsertInstance(ctx context.Context, project, zone string, inst *compute.Instance) (*compute.Operation, error)
	StartInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error)
	StopInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error)
	DeleteInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error)
	ListDisks(ctx context.Context, project, zone, filter string) ([]*compute.Disk, error)
	DeleteDisk(ctx context.Context, project, zone, name string) (*compute.Operation, error)
	WaitZoneOperation(ctx context.Context, project, zone, opName string) error
}

// BillingAPI abstracts Cloud Billing project link queries for kill-switch enforcement.
type BillingAPI interface {
	GetProjectBillingInfo(ctx context.Context, projectID string) (ProjectBillingInfo, error)
}

var (
	// ErrInvalid aliases scaleset.ErrInvalid for malformed requests/config.
	ErrInvalid = scaleset.ErrInvalid
	// ErrNotFound aliases scaleset.ErrNotFound when a GCE resource does not exist.
	ErrNotFound = scaleset.ErrNotFound
	// ErrConflict aliases scaleset.ErrConflict on reservation/digest mismatches.
	ErrConflict = scaleset.ErrConflict
	// ErrDenied aliases scaleset.ErrDenied for auth/policy rejections.
	ErrDenied = scaleset.ErrDenied
	// ErrUnavailable aliases scaleset.ErrUnavailable for transient/capacity errors.
	ErrUnavailable = scaleset.ErrUnavailable
	// ErrSettling aliases scaleset.ErrSettling while an operation is in progress.
	ErrSettling = scaleset.ErrSettling
	// ErrProtocol aliases scaleset.ErrProtocol for malformed upstream responses.
	ErrProtocol = scaleset.ErrProtocol
	// ErrBudgetExhausted aliases labsupply.ErrBudgetExhausted when caps/kill-switch trigger.
	ErrBudgetExhausted = labsupply.ErrBudgetExhausted
	// ErrQuotaExhausted aliases labsupply.ErrQuotaExhausted when all zones fail quota/stockout.
	ErrQuotaExhausted = labsupply.ErrQuotaExhausted
	// ErrBillingDisabled aliases scaleset.ErrBillingDisabled when GCP returns HTTP 403 BILLING_DISABLED.
	ErrBillingDisabled = scaleset.ErrBillingDisabled
)

type gceComputeClient struct {
	svc *compute.Service
}

type gcpBillingClient struct {
	svc *cloudbilling.APIService
}

func newGCPServices(ctx context.Context, cfg ProviderConfig) (ComputeAPI, BillingAPI, error) {
	opts := []option.ClientOption{
		option.WithScopes(
			compute.CloudPlatformScope,
			cloudbilling.CloudBillingReadonlyScope,
		),
	}
	if cfg.CredentialsFile != "" {
		if err := privatefile.Check(cfg.CredentialsFile); err != nil {
			return nil, nil, fmt.Errorf("%w: credentials_file policy: %v", ErrDenied, err)
		}
		data, err := os.ReadFile(cfg.CredentialsFile)
		defer clear(data)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: read credentials_file: %v", ErrDenied, err)
		}
		opts = append(opts, option.WithAuthCredentialsJSON(option.ServiceAccount, data))
	}
	computeSvc, err := compute.NewService(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: create GCE compute service: %v", ErrUnavailable, err)
	}
	billingSvc, err := cloudbilling.NewService(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: create Cloud Billing service: %v", ErrUnavailable, err)
	}
	return &gceComputeClient{svc: computeSvc}, &gcpBillingClient{svc: billingSvc}, nil
}

func (c *gceComputeClient) GetImage(ctx context.Context, project, image string) (*compute.Image, error) {
	return c.svc.Images.Get(project, image).Context(ctx).Do()
}

func (c *gceComputeClient) GetImageFromFamily(ctx context.Context, project, family string) (*compute.Image, error) {
	return c.svc.Images.GetFromFamily(project, family).Context(ctx).Do()
}

func (c *gceComputeClient) GetNetwork(ctx context.Context, project, network string) (*compute.Network, error) {
	return c.svc.Networks.Get(project, network).Context(ctx).Do()
}

func (c *gceComputeClient) GetSubnetwork(ctx context.Context, project, region, subnetwork string) (*compute.Subnetwork, error) {
	return c.svc.Subnetworks.Get(project, region, subnetwork).Context(ctx).Do()
}

func (c *gceComputeClient) GetInstance(ctx context.Context, project, zone, name string) (*compute.Instance, error) {
	return c.svc.Instances.Get(project, zone, name).Context(ctx).Do()
}

func (c *gceComputeClient) ListInstances(ctx context.Context, project, zone, filter string) ([]*compute.Instance, error) {
	var out []*compute.Instance
	req := c.svc.Instances.List(project, zone).Context(ctx)
	if filter != "" {
		req = req.Filter(filter)
	}
	err := req.Pages(ctx, func(page *compute.InstanceList) error {
		out = append(out, page.Items...)
		return nil
	})
	return out, err
}

func (c *gceComputeClient) InsertInstance(ctx context.Context, project, zone string, inst *compute.Instance) (*compute.Operation, error) {
	return c.svc.Instances.Insert(project, zone, inst).Context(ctx).Do()
}

func (c *gceComputeClient) StartInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	return c.svc.Instances.Start(project, zone, name).Context(ctx).Do()
}

func (c *gceComputeClient) StopInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	return c.svc.Instances.Stop(project, zone, name).Context(ctx).Do()
}

func (c *gceComputeClient) DeleteInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	return c.svc.Instances.Delete(project, zone, name).Context(ctx).Do()
}

func (c *gceComputeClient) ListDisks(ctx context.Context, project, zone, filter string) ([]*compute.Disk, error) {
	var out []*compute.Disk
	req := c.svc.Disks.List(project, zone).Context(ctx)
	if filter != "" {
		req = req.Filter(filter)
	}
	err := req.Pages(ctx, func(page *compute.DiskList) error {
		out = append(out, page.Items...)
		return nil
	})
	return out, err
}

func (c *gceComputeClient) DeleteDisk(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	return c.svc.Disks.Delete(project, zone, name).Context(ctx).Do()
}

func (c *gceComputeClient) WaitZoneOperation(ctx context.Context, project, zone, opName string) error {
	if strings.TrimSpace(opName) == "" {
		return nil
	}
	for {
		op, err := c.svc.ZoneOperations.Wait(project, zone, opName).Context(ctx).Do()
		if err != nil {
			return err
		}
		if op != nil && op.Status == "DONE" {
			return operationError(op)
		}
		timer := time.NewTimer(pollFrequency)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func operationError(op *compute.Operation) error {
	if op == nil || op.Error == nil || len(op.Error.Errors) == 0 {
		return nil
	}
	parts := make([]string, 0, len(op.Error.Errors))
	for _, item := range op.Error.Errors {
		if item == nil {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: %s", item.Code, item.Message))
	}
	if len(parts) == 0 {
		return nil
	}
	return fmt.Errorf("GCE operation %s failed (%d %s): %s",
		op.Name, op.HttpErrorStatusCode, op.HttpErrorMessage, strings.Join(parts, "; "))
}

func (c *gcpBillingClient) GetProjectBillingInfo(ctx context.Context, projectID string) (ProjectBillingInfo, error) {
	resName := "projects/" + strings.TrimSpace(projectID)
	info, err := c.svc.Projects.GetBillingInfo(resName).Context(ctx).Do()
	if err != nil {
		return ProjectBillingInfo{}, classifyGCPError(err)
	}
	if info == nil {
		return ProjectBillingInfo{}, fmt.Errorf("%w: empty Cloud Billing response for %s", ErrProtocol, resName)
	}
	return ProjectBillingInfo{
		ProjectID:          info.ProjectId,
		BillingAccountName: info.BillingAccountName,
		BillingEnabled:     info.BillingEnabled,
	}, nil
}
