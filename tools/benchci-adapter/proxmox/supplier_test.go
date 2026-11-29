// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"testing"

	"benchci/labsupply"
)

func TestResolveTopologyPreservesApprovedLinuxPool(t *testing.T) {
	topology := labsupply.Topology{
		Node: "pve1", Pool: "ra8-tf-lab", Storage: "ra8-tf-lab", Bridge: "vmbr19",
		TemplateVMID: 9001, TemplateName: "ra8-lab-debian-template",
		RequestedVMIDs: []int{9020},
	}
	profiles, err := resolveTopology(topology)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 19 || profiles[9020].IPv4Address != "10.250.19.30/24" ||
		profiles[9020].VMName != "ra8-lab-ci-9020" {
		t.Fatalf("unexpected Linux profile set")
	}
	if _, exists := profiles[9021]; exists {
		t.Fatal("Windows VM ID must remain outside the Linux pool")
	}
	topology.Bridge = "unapproved"
	if _, err := resolveTopology(topology); err == nil {
		t.Fatal("unapproved bridge was accepted")
	}
}
