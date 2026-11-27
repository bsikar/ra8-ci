// SPDX-License-Identifier: MIT

package provision

import "testing"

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
