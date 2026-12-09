// SPDX-License-Identifier: MIT

package github

import "testing"

func TestSessionEnvironmentLoadsCanonicalValues(t *testing.T) {
	for name, value := range map[string]string{
		EnvConfigURL: "https://github.com/example/project", EnvAppClientID: "test-client",
		EnvInstallationID: "12", EnvPrivateKeyFile: "fixture.pem", EnvOwner: "example",
		EnvScaleSetID: "34", EnvMaxRunners: "1",
	} {
		t.Setenv(name, value)
	}
	cfg, enabled, err := LoadSessionConfigFromEnv()
	if err != nil || !enabled || cfg.ScaleSetID != 34 || cfg.MaxRunners != 1 {
		t.Fatalf("canonical session configuration = %v, enabled %t, error %v", cfg, enabled, err)
	}

	t.Setenv(EnvScaleSetID, "malformed")
	if _, _, err := LoadSessionConfigFromEnv(); err == nil {
		t.Fatal("malformed RA8_CI_GITHUB_SCALE_SET_ID unexpectedly succeeded")
	}
}
