// SPDX-License-Identifier: MIT

package cli

import (
	"testing"

	"github.com/bsikar/benchci/labsupply"
)

func TestParseMaxConcurrentVMs(t *testing.T) {
	t.Setenv("BENCHCI_MAX_CONCURRENT_VMS", "")
	t.Setenv("RA8CI_MAX_CONCURRENT_VMS", "")

	if got, err := parseMaxConcurrentVMs(); err != nil || got != 0 {
		t.Fatalf("unset parseMaxConcurrentVMs() = (%d, %v), want (0, nil)", got, err)
	}

	t.Setenv("RA8CI_MAX_CONCURRENT_VMS", "3")
	if got, err := parseMaxConcurrentVMs(); err != nil || got != 3 {
		t.Fatalf("alias parseMaxConcurrentVMs() = (%d, %v), want (3, nil)", got, err)
	}

	t.Setenv("BENCHCI_MAX_CONCURRENT_VMS", "1000")
	if got, err := parseMaxConcurrentVMs(); err != nil || got != 1000 {
		t.Fatalf("canonical parseMaxConcurrentVMs() = (%d, %v), want (1000, nil)", got, err)
	}

	t.Setenv("BENCHCI_MAX_CONCURRENT_VMS", "0")
	if got, err := parseMaxConcurrentVMs(); err != nil || got != 0 {
		t.Fatalf("zero parseMaxConcurrentVMs() = (%d, %v), want (0, nil)", got, err)
	}

	for _, bad := range []string{"-1", "1001", "abc", "1.5"} {
		t.Setenv("BENCHCI_MAX_CONCURRENT_VMS", bad)
		if _, err := parseMaxConcurrentVMs(); err == nil {
			t.Fatalf("parseMaxConcurrentVMs() with %q unexpectedly succeeded", bad)
		}
	}
}

func TestEffectiveScaleSetCapacity(t *testing.T) {
	tests := []struct {
		name        string
		maxRunners  int
		globalCap   int
		totalActive int
		myActive    int
		want        int
	}{
		{name: "idle below cap", maxRunners: 4, globalCap: 3, totalActive: 0, myActive: 0, want: 3},
		{name: "clamped by maxRunners", maxRunners: 2, globalCap: 5, totalActive: 0, myActive: 0, want: 2},
		{name: "shared across scale sets", maxRunners: 4, globalCap: 4, totalActive: 3, myActive: 1, want: 2},
		{name: "other scale set fills cap", maxRunners: 4, globalCap: 2, totalActive: 2, myActive: 0, want: 0},
		{name: "preserves own active when over cap", maxRunners: 4, globalCap: 2, totalActive: 3, myActive: 1, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := effectiveScaleSetCapacity(tt.maxRunners, tt.globalCap, tt.totalActive, tt.myActive); got != tt.want {
				t.Fatalf("effectiveScaleSetCapacity(%d, %d, %d, %d) = %d, want %d",
					tt.maxRunners, tt.globalCap, tt.totalActive, tt.myActive, got, tt.want)
			}
		})
	}
}

func TestBuildRunnerProfilesPropagatesGuestOS(t *testing.T) {
	cfg := controllerConfig{
		topology: labsupply.ResolvedTopology{
			GuestOS:      "windows",
			TemplateID:   "9012",
			TemplateName: "ra8-lab-windows-template",
			Location:     "pve1",
			Scope:        "ra8-tf-lab",
			Storage:      "ra8-tf-lab",
			Network:      "vmbr19",
			InstanceIDs:  []string{"9021", "9022"},
			Profiles: map[string]labsupply.RunnerProfile{
				"9021": {InstanceID: "9021", GuestOS: "windows", Name: "ra8-lab-ci-9021"},
				"9022": {InstanceID: "9022", GuestOS: "", Name: "ra8-lab-ci-9022"},
			},
		},
		runnerNames: map[string]string{
			"9021": "runner-9021",
			"9022": "runner-9022",
		},
	}
	profiles := buildRunnerProfiles(cfg)
	if profiles["9021"].GuestOS != "windows" {
		t.Fatalf("explicit profiles[9021].GuestOS = %q, want windows", profiles["9021"].GuestOS)
	}
	if profiles["9022"].GuestOS != "windows" {
		t.Fatalf("fallback profiles[9022].GuestOS = %q, want windows", profiles["9022"].GuestOS)
	}
}
