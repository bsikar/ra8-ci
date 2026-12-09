// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"fmt"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
)

const pollFrequency = 3 * time.Second

// ComputeAPI abstracts Azure Compute operations for deterministic unit testing.
type ComputeAPI interface {
	GetVM(ctx context.Context, rg, name string, expandInstanceView bool) (armcompute.VirtualMachine, error)
	ListVMs(ctx context.Context, rg string) ([]armcompute.VirtualMachine, error)
	CreateOrUpdateVM(ctx context.Context, rg, name string, params armcompute.VirtualMachine) (armcompute.VirtualMachine, string, error)
	StartVM(ctx context.Context, rg, name string) (string, error)
	PowerOffVM(ctx context.Context, rg, name string, skipShutdown bool) (string, error)
	DeleteVM(ctx context.Context, rg, name string) (string, error)
	ListDisks(ctx context.Context, rg string) ([]armcompute.Disk, error)
	DeleteDisk(ctx context.Context, rg, diskName string) error
	GetGalleryImageVersion(ctx context.Context, rg, gallery, image, version string) (armcompute.GalleryImageVersion, error)
	ListGalleryImageVersions(ctx context.Context, rg, gallery, image string) ([]armcompute.GalleryImageVersion, error)
}

// NetworkAPI abstracts Azure Network operations for deterministic unit testing.
type NetworkAPI interface {
	GetSubnet(ctx context.Context, rg, vnet, subnet string) (armnetwork.Subnet, error)
	CreateOrUpdateNIC(ctx context.Context, rg, name string, params armnetwork.Interface) (armnetwork.Interface, error)
	GetNIC(ctx context.Context, rg, name string) (armnetwork.Interface, error)
	ListNICs(ctx context.Context, rg string) ([]armnetwork.Interface, error)
	DeleteNIC(ctx context.Context, rg, name string) error
	CreateOrUpdatePublicIP(ctx context.Context, rg, name string, params armnetwork.PublicIPAddress) (armnetwork.PublicIPAddress, error)
	GetPublicIP(ctx context.Context, rg, name string) (armnetwork.PublicIPAddress, error)
	ListPublicIPs(ctx context.Context, rg string) ([]armnetwork.PublicIPAddress, error)
	DeletePublicIP(ctx context.Context, rg, name string) error
	GetSecurityRule(ctx context.Context, rg, nsgName, ruleName string) (armnetwork.SecurityRule, error)
	CreateOrUpdateSecurityRule(ctx context.Context, rg, nsgName, ruleName string, params armnetwork.SecurityRule) (armnetwork.SecurityRule, error)
}

type sdkComputeClient struct {
	vms       *armcompute.VirtualMachinesClient
	disks     *armcompute.DisksClient
	galleries *armcompute.GalleryImageVersionsClient
}

type sdkNetworkClient struct {
	subnets       *armnetwork.SubnetsClient
	nics          *armnetwork.InterfacesClient
	pips          *armnetwork.PublicIPAddressesClient
	securityRules *armnetwork.SecurityRulesClient
}

func newSDKClients(subscriptionID string, cred azcore.TokenCredential, opts *arm.ClientOptions) (ComputeAPI, NetworkAPI, error) {
	computeFactory, err := armcompute.NewClientFactory(subscriptionID, cred, opts)
	if err != nil {
		return nil, nil, fmt.Errorf("create azure compute client factory: %w", err)
	}
	networkFactory, err := armnetwork.NewClientFactory(subscriptionID, cred, opts)
	if err != nil {
		return nil, nil, fmt.Errorf("create azure network client factory: %w", err)
	}
	return &sdkComputeClient{
		vms:       computeFactory.NewVirtualMachinesClient(),
		disks:     computeFactory.NewDisksClient(),
		galleries: computeFactory.NewGalleryImageVersionsClient(),
	}, &sdkNetworkClient{
		subnets:       networkFactory.NewSubnetsClient(),
		nics:          networkFactory.NewInterfacesClient(),
		pips:          networkFactory.NewPublicIPAddressesClient(),
		securityRules: networkFactory.NewSecurityRulesClient(),
	}, nil
}

func (c *sdkComputeClient) GetVM(ctx context.Context, rg, name string, expandInstanceView bool) (armcompute.VirtualMachine, error) {
	var opts *armcompute.VirtualMachinesClientGetOptions
	if expandInstanceView {
		exp := armcompute.InstanceViewTypesInstanceView
		opts = &armcompute.VirtualMachinesClientGetOptions{Expand: &exp}
	}
	resp, err := c.vms.Get(ctx, rg, name, opts)
	if err != nil {
		return armcompute.VirtualMachine{}, err
	}
	return resp.VirtualMachine, nil
}

func (c *sdkComputeClient) ListVMs(ctx context.Context, rg string) ([]armcompute.VirtualMachine, error) {
	pager := c.vms.NewListPager(rg, nil)
	var out []armcompute.VirtualMachine
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, vm := range page.Value {
			if vm != nil {
				out = append(out, *vm)
			}
		}
	}
	return out, nil
}

func (c *sdkComputeClient) CreateOrUpdateVM(ctx context.Context, rg, name string, params armcompute.VirtualMachine) (armcompute.VirtualMachine, string, error) {
	poller, err := c.vms.BeginCreateOrUpdate(ctx, rg, name, params, nil)
	if err != nil {
		return armcompute.VirtualMachine{}, "", err
	}
	resp, err := poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency})
	if err != nil {
		return armcompute.VirtualMachine{}, "", err
	}
	return resp.VirtualMachine, "az-create-" + rg + "-" + name, nil
}

func (c *sdkComputeClient) StartVM(ctx context.Context, rg, name string) (string, error) {
	poller, err := c.vms.BeginStart(ctx, rg, name, nil)
	if err != nil {
		return "", err
	}
	if _, err := poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency}); err != nil {
		return "", err
	}
	return "az-start-" + rg + "-" + name, nil
}

func (c *sdkComputeClient) PowerOffVM(ctx context.Context, rg, name string, skipShutdown bool) (string, error) {
	poller, err := c.vms.BeginPowerOff(ctx, rg, name, &armcompute.VirtualMachinesClientBeginPowerOffOptions{
		SkipShutdown: &skipShutdown,
	})
	if err != nil {
		return "", err
	}
	if _, err := poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency}); err != nil {
		return "", err
	}
	return "az-stop-" + rg + "-" + name, nil
}

func (c *sdkComputeClient) DeleteVM(ctx context.Context, rg, name string) (string, error) {
	poller, err := c.vms.BeginDelete(ctx, rg, name, nil)
	if err != nil {
		return "", err
	}
	if _, err := poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency}); err != nil {
		return "", err
	}
	return "az-delete-" + rg + "-" + name, nil
}

func (c *sdkComputeClient) ListDisks(ctx context.Context, rg string) ([]armcompute.Disk, error) {
	pager := c.disks.NewListByResourceGroupPager(rg, nil)
	var out []armcompute.Disk
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, d := range page.Value {
			if d != nil {
				out = append(out, *d)
			}
		}
	}
	return out, nil
}

func (c *sdkComputeClient) DeleteDisk(ctx context.Context, rg, diskName string) error {
	poller, err := c.disks.BeginDelete(ctx, rg, diskName, nil)
	if err != nil {
		return err
	}
	_, err = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency})
	return err
}

func (c *sdkComputeClient) GetGalleryImageVersion(ctx context.Context, rg, gallery, image, version string) (armcompute.GalleryImageVersion, error) {
	resp, err := c.galleries.Get(ctx, rg, gallery, image, version, nil)
	if err != nil {
		return armcompute.GalleryImageVersion{}, err
	}
	return resp.GalleryImageVersion, nil
}

func (c *sdkComputeClient) ListGalleryImageVersions(ctx context.Context, rg, gallery, image string) ([]armcompute.GalleryImageVersion, error) {
	pager := c.galleries.NewListByGalleryImagePager(rg, gallery, image, nil)
	var out []armcompute.GalleryImageVersion
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range page.Value {
			if v != nil {
				out = append(out, *v)
			}
		}
	}
	return out, nil
}

func (c *sdkNetworkClient) GetSubnet(ctx context.Context, rg, vnet, subnet string) (armnetwork.Subnet, error) {
	resp, err := c.subnets.Get(ctx, rg, vnet, subnet, nil)
	if err != nil {
		return armnetwork.Subnet{}, err
	}
	return resp.Subnet, nil
}

func (c *sdkNetworkClient) CreateOrUpdateNIC(ctx context.Context, rg, name string, params armnetwork.Interface) (armnetwork.Interface, error) {
	poller, err := c.nics.BeginCreateOrUpdate(ctx, rg, name, params, nil)
	if err != nil {
		return armnetwork.Interface{}, err
	}
	resp, err := poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency})
	if err != nil {
		return armnetwork.Interface{}, err
	}
	return resp.Interface, nil
}

func (c *sdkNetworkClient) GetNIC(ctx context.Context, rg, name string) (armnetwork.Interface, error) {
	resp, err := c.nics.Get(ctx, rg, name, nil)
	if err != nil {
		return armnetwork.Interface{}, err
	}
	return resp.Interface, nil
}

func (c *sdkNetworkClient) ListNICs(ctx context.Context, rg string) ([]armnetwork.Interface, error) {
	pager := c.nics.NewListPager(rg, nil)
	var out []armnetwork.Interface
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, n := range page.Value {
			if n != nil {
				out = append(out, *n)
			}
		}
	}
	return out, nil
}

func (c *sdkNetworkClient) DeleteNIC(ctx context.Context, rg, name string) error {
	poller, err := c.nics.BeginDelete(ctx, rg, name, nil)
	if err != nil {
		return err
	}
	_, err = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency})
	return err
}

func (c *sdkNetworkClient) CreateOrUpdatePublicIP(ctx context.Context, rg, name string, params armnetwork.PublicIPAddress) (armnetwork.PublicIPAddress, error) {
	poller, err := c.pips.BeginCreateOrUpdate(ctx, rg, name, params, nil)
	if err != nil {
		return armnetwork.PublicIPAddress{}, err
	}
	resp, err := poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency})
	if err != nil {
		return armnetwork.PublicIPAddress{}, err
	}
	return resp.PublicIPAddress, nil
}

func (c *sdkNetworkClient) GetPublicIP(ctx context.Context, rg, name string) (armnetwork.PublicIPAddress, error) {
	resp, err := c.pips.Get(ctx, rg, name, nil)
	if err != nil {
		return armnetwork.PublicIPAddress{}, err
	}
	return resp.PublicIPAddress, nil
}

func (c *sdkNetworkClient) ListPublicIPs(ctx context.Context, rg string) ([]armnetwork.PublicIPAddress, error) {
	pager := c.pips.NewListPager(rg, nil)
	var out []armnetwork.PublicIPAddress
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.Value {
			if p != nil {
				out = append(out, *p)
			}
		}
	}
	return out, nil
}

func (c *sdkNetworkClient) DeletePublicIP(ctx context.Context, rg, name string) error {
	poller, err := c.pips.BeginDelete(ctx, rg, name, nil)
	if err != nil {
		return err
	}
	_, err = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency})
	return err
}

func (c *sdkNetworkClient) GetSecurityRule(ctx context.Context, rg, nsgName, ruleName string) (armnetwork.SecurityRule, error) {
	resp, err := c.securityRules.Get(ctx, rg, nsgName, ruleName, nil)
	if err != nil {
		return armnetwork.SecurityRule{}, err
	}
	return resp.SecurityRule, nil
}

func (c *sdkNetworkClient) CreateOrUpdateSecurityRule(ctx context.Context, rg, nsgName, ruleName string, params armnetwork.SecurityRule) (armnetwork.SecurityRule, error) {
	poller, err := c.securityRules.BeginCreateOrUpdate(ctx, rg, nsgName, ruleName, params, nil)
	if err != nil {
		return armnetwork.SecurityRule{}, err
	}
	resp, err := poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: pollFrequency})
	if err != nil {
		return armnetwork.SecurityRule{}, err
	}
	return resp.SecurityRule, nil
}
