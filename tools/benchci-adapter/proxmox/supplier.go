// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"errors"
	"fmt"

	"benchci/labsupply"
	"benchci/scaleset"
)

// Supplier builds the Proxmox controller adapter from the engine's spec, so
// the integration, not the engine, constructs the lab controller.
func Supplier(_ context.Context, spec labsupply.Spec) (scaleset.Controller, error) {
	return New(Config{
		Endpoint:         spec.Endpoint,
		CAFile:           spec.CAFile,
		TokenFile:        spec.TokenFile,
		Node:             spec.Node,
		Pool:             spec.Pool,
		Storage:          spec.Storage,
		AllowedVMIDs:     spec.AllowedVMIDs,
		TemplateVMIDs:    spec.TemplateVMIDs,
		Bridges:          spec.Bridges,
		OperationTimeout: spec.OperationTimeout,
	})
}

func resolveTopology(topology labsupply.Topology) (map[int]labsupply.RunnerNetwork, error) {
	if topology.Node != "pve1" || topology.Pool != "ra8-tf-lab" ||
		topology.Storage != "ra8-tf-lab" || topology.Bridge != "vmbr19" ||
		topology.TemplateVMID != 9001 || topology.TemplateName != "ra8-lab-debian-template" {
		return nil, errors.New("controller configuration does not match the approved Proxmox lab")
	}
	profiles := make(map[int]labsupply.RunnerNetwork, 19)
	for vmid := 9020; LifecycleVMIDAllowed(vmid); vmid++ {
		// This ID is reserved for the Windows guest.
		if vmid == 9021 {
			continue
		}
		profiles[vmid] = labsupply.RunnerNetwork{
			VMName:      fmt.Sprintf("ra8-lab-ci-%d", vmid),
			IPv4Address: fmt.Sprintf("10.250.19.%d/24", vmid-8990),
			IPv4Gateway: "10.250.19.1",
			UserName:    "ra8ci",
		}
	}
	return profiles, nil
}

func init() {
	labsupply.New = Supplier
	labsupply.ResolveTopology = resolveTopology
	labsupply.VMIDAllowed = LifecycleVMIDAllowed
}
