// SPDX-License-Identifier: MIT

package provision

import (
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestRunnerProfileRequiresPrivateIPv4EndpointsOnOneSubnet(t *testing.T) {
	tests := []struct {
		name    string
		address string
		gateway string
		valid   bool
	}{
		{"private provider subnet", "172.20.4.22/24", "172.20.4.1", true},
		{"different subnet", "172.20.4.22/24", "172.20.5.1", false},
		{"public subnet", "192.0.2.22/24", "192.0.2.1", false},
		{"shared address", "172.20.4.22/24", "172.20.4.22", false},
		{"network address", "172.20.4.0/24", "172.20.4.1", false},
		{"broadcast gateway", "172.20.4.22/24", "172.20.4.255", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validRunnerIPv4(tt.address, tt.gateway); got != tt.valid {
				t.Fatalf("validRunnerIPv4(%q, %q) = %v, want %v", tt.address, tt.gateway, got, tt.valid)
			}
		})
	}
}

func TestBuildVariablesInputPropagatesGuestOS(t *testing.T) {
	var captured labsupply.RunnerProfile
	p := &TerraformRunnerProvisioner{
		config: TerraformRunnerConfig{
			BuildVariables: func(in labsupply.TerraformVariablesInput) (map[string]any, error) {
				captured = in.Profile
				return map[string]any{"guest_os": in.Profile.GuestOS}, nil
			},
		},
	}
	profile := TerraformRunnerProfile{
		InstanceID:   "9021",
		GuestOS:      "windows",
		Name:         "ra8-lab-ci-9021",
		TemplateID:   "9012",
		TemplateName: "ra8-lab-windows-template",
	}
	vm := store.RunnerVM{
		ID:                  "01a23eba-c78f-7712-84e5-5341fce815f4",
		CreationOperationID: "01a23eba-c78f-7544-93f9-581313a6cd61",
		RunnerVMInput: store.RunnerVMInput{
			InstanceID: "9021",
		},
	}
	input := p.buildVariablesInput(vm, profile, "8287a1f26338abe3", "ssh-ed25519 AAAA", false, false)
	if _, err := p.config.BuildVariables(input); err != nil {
		t.Fatalf("BuildVariables() error = %v", err)
	}
	if captured.GuestOS != "windows" {
		t.Fatalf("BuildVariables received Profile.GuestOS = %q, want windows", captured.GuestOS)
	}
}
