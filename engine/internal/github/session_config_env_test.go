// SPDX-License-Identifier: MIT

package github

import (
	"strings"
	"testing"
)

func TestSessionEnvironmentPrefersCanonicalValues(t *testing.T) {
	for name, value := range map[string]string{
		EnvConfigURL: "https://github.com/example/project", EnvAppClientID: "test-client",
		EnvInstallationID: "12", EnvPrivateKeyFile: "fixture.pem", EnvOwner: "example",
		EnvScaleSetID: "34", EnvMaxRunners: "1",
	} {
		t.Setenv(name, "")
		t.Setenv("BENCHCI_"+strings.TrimPrefix(name, "RA8CI_"), value)
	}
	t.Setenv(EnvScaleSetID, "malformed")
	cfg, enabled, err := LoadSessionConfigFromEnv()
	if err != nil || !enabled || cfg.ScaleSetID != 34 || cfg.MaxRunners != 1 {
		t.Fatalf("canonical session configuration = %v, enabled %t, error %v", cfg, enabled, err)
	}

	t.Setenv("BENCHCI_GITHUB_SCALE_SET_ID", "")
	t.Setenv(EnvScaleSetID, "25")
	cfg, enabled, err = LoadSessionConfigFromEnv()
	if err != nil || !enabled || cfg.ScaleSetID != 25 {
		t.Fatalf("legacy session ID fallback = %d, enabled %t, error %v", cfg.ScaleSetID, enabled, err)
	}
}
