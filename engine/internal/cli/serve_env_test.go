// SPDX-License-Identifier: MIT

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerAcceptsBothRuntimeEnvironmentPrefixes(t *testing.T) {
	required := []string{
		"DATABASE_URL", "TLS_CERT", "TLS_KEY", "CLIENT_CA", "LISTEN_ADDR", "TERRAFORM_STATE_KEY_FILE",
	}
	for _, prefix := range []string{"BENCHCI_", "RA8CI_"} {
		t.Run(prefix, func(t *testing.T) {
			for _, name := range required {
				t.Setenv("BENCHCI_"+name, "")
				t.Setenv("RA8CI_"+name, "")
				t.Setenv(prefix+name, "fixture")
			}
			path := filepath.Join(t.TempDir(), "deployment.yml")
			if err := os.WriteFile(path, []byte("[invalid"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RA8CI_DEPLOYMENT_FILE", "")
			t.Setenv("BENCHCI_DEPLOYMENT_FILE", path)
			if err := serve(t.Context()); err == nil || !strings.Contains(err.Error(), "load deployment configuration") {
				t.Fatalf("server should have accepted its environment and rejected the fixture deployment, got %v", err)
			}
		})
	}
}
