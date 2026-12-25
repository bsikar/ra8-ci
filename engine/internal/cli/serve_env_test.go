// SPDX-License-Identifier: MIT

package cli

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerAcceptsBothRuntimeEnvironmentPrefixes(t *testing.T) {
	required := []string{
		"DATABASE_URL", "TLS_CERT", "TLS_KEY", "CLIENT_CA", "LISTEN_ADDR", "TERRAFORM_STATE_KEY_FILE",
	}
	for _, prefix := range []string{"RA8_CI_", "RA8_CI_"} {
		t.Run(prefix, func(t *testing.T) {
			for _, name := range required {
				t.Setenv("RA8_CI_"+name, "")
				t.Setenv("RA8_CI_"+name, "")
				t.Setenv(prefix+name, "fixture")
			}
			path := filepath.Join(t.TempDir(), "deployment.yml")
			if err := os.WriteFile(path, []byte("[invalid"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RA8_CI_DEPLOYMENT_FILE", "")
			t.Setenv("RA8_CI_DEPLOYMENT_FILE", path)
			if err := serve(t.Context()); err == nil || !strings.Contains(err.Error(), "load deployment configuration") {
				t.Fatalf("server should have accepted its environment and rejected the fixture deployment, got %v", err)
			}
		})
	}
}

func TestLoadTerraformStateKeyFilePolicy(t *testing.T) {
	dir := t.TempDir()
	keyBytes := bytes.Repeat([]byte{0x5a}, 32)
	encoded := base64.StdEncoding.EncodeToString(keyBytes)

	validPath := filepath.Join(dir, "state.key")
	if err := os.WriteFile(validPath, []byte(encoded), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadTerraformStateKeyFile(validPath)
	if err != nil {
		t.Fatalf("loadTerraformStateKeyFile(valid) error = %v", err)
	}
	if !bytes.Equal(got, keyBytes) {
		t.Fatalf("decoded key mismatch")
	}

	// Reject world/group-readable key file.
	loosePath := filepath.Join(dir, "loose.key")
	if err := os.WriteFile(loosePath, []byte(encoded), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTerraformStateKeyFile(loosePath); err == nil {
		t.Fatal("expected error for 0644 state key file")
	}

	// Reject symlink to valid key file.
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(validPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTerraformStateKeyFile(linkPath); err == nil {
		t.Fatal("expected error for symlink state key file")
	}
}
