// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func writeTempHILKey(t *testing.T, mode os.FileMode) (string, []byte) {
	t.Helper()
	raw := bytes.Repeat([]byte{0x5a}, 32)
	b64 := base64.StdEncoding.EncodeToString(raw)
	path := filepath.Join(t.TempDir(), "hil-upload.key")
	if err := os.WriteFile(path, []byte(b64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path, raw
}

func TestLoadHILArtifactServerConfig(t *testing.T) {
	keyPath, rawKey := writeTempHILKey(t, 0o600)
	dir := filepath.Join(t.TempDir(), "hil-artifacts")

	clearAll := func() {
		for _, k := range []string{
			"HIL_ARTIFACT_DIR", "HIL_UPLOAD_LISTEN_ADDR", "HIL_UPLOAD_KEY_FILE",
			"HIL_UPLOAD_ALLOWED_WORKFLOW_REFS", "HIL_ARTIFACT_MAX_BYTES", "HIL_ARTIFACT_TTL",
		} {
			t.Setenv("RA8_CI_"+k, "")
			t.Setenv("RA8_CI_"+k, "")
		}
	}

	clearAll()
	t.Setenv("RA8_CI_HIL_UPLOAD_LISTEN_ADDR", "127.0.0.1:8445")
	if _, _, _, _, err := loadHILArtifactServerConfig(); err == nil {
		t.Fatal("listen addr without artifact dir / key should fail closed")
	}

	clearAll()
	t.Setenv("RA8_CI_HIL_ARTIFACT_DIR", dir)
	t.Setenv("RA8_CI_HIL_UPLOAD_LISTEN_ADDR", "10.250.20.10:8445")
	t.Setenv("RA8_CI_HIL_UPLOAD_KEY_FILE", keyPath)
	t.Setenv("RA8_CI_HIL_UPLOAD_ALLOWED_WORKFLOW_REFS", "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main")
	t.Setenv("RA8_CI_HIL_ARTIFACT_MAX_BYTES", "1048576")
	t.Setenv("RA8_CI_HIL_ARTIFACT_TTL", "12h")

	cfg, listen, key, refs, err := loadHILArtifactServerConfig()
	if err != nil {
		t.Fatalf("valid loadHILArtifactServerConfig() error = %v", err)
	}
	if cfg == nil || cfg.RootDir != dir || cfg.MaxTotalBytes != 1048576 || cfg.TTL != 12*time.Hour {
		t.Fatalf("unexpected hilstore cfg: %+v", cfg)
	}
	if listen != "10.250.20.10:8445" || !bytes.Equal(key, rawKey) || len(refs) != 1 {
		t.Fatalf("unexpected listen=%q refs=%v", listen, refs)
	}
}

func TestControllerHILUploadValidationAndWorkflowGating(t *testing.T) {
	keyPath, rawKey := writeTempHILKey(t, 0o600)
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	allowedRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	cfg := &controllerHILArtifactUploadCfg{
		ServerURL:           "https://10.250.20.10:8445",
		ServerCABundleFile:  caPath,
		UploadKeyFile:       keyPath,
		AllowedWorkflowRefs: []string{allowedRef},
	}
	if err := validateHILArtifactUploadCfg(cfg); err != nil {
		t.Fatalf("valid validateHILArtifactUploadCfg() error = %v", err)
	}

	// Non-allowlisted PR or dev ref must NOT receive an upload token.
	now := time.Date(2026, 12, 7, 20, 30, 0, 0, time.UTC)
	for _, ref := range []string{
		"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4334/merge",
		"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
	} {
		vm := store.RunnerVM{
			ID: "01a2530f-dc99-7943-9382-53475b504a32",
			RunnerVMInput: store.RunnerVMInput{
				Repository:    "bsikar/ra8-firmware",
				WorkflowRunID: 424242,
				WorkflowRef:   ref,
				CommitSHA:     strings.Repeat("ab", 20),
			},
		}
		_, _, enabled, err := buildHILUploadSpecForVM(cfg, vm, now)
		if err != nil || enabled {
			t.Fatalf("ref %q should not enable HIL upload (enabled=%t err=%v)", ref, enabled, err)
		}
	}

	// Allowlisted main ref receives signed, verifiable token + CA PEM.
	mainVM := store.RunnerVM{
		ID: "01a2530f-dc99-7943-9382-53475b504a32",
		RunnerVMInput: store.RunnerVMInput{
			Repository:    "bsikar/ra8-firmware",
			WorkflowRunID: 424242,
			WorkflowRef:   allowedRef,
			CommitSHA:     strings.Repeat("cd", 20),
		},
	}
	tok, caPEM, enabled, err := buildHILUploadSpecForVM(cfg, mainVM, now)
	if err != nil || !enabled {
		t.Fatalf("main ref should enable HIL upload (enabled=%t err=%v)", enabled, err)
	}
	if !bytes.Contains(caPEM, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("CA bundle bytes missing")
	}
	claims, err := hilstore.VerifyUploadToken(rawKey, tok, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyUploadToken() error = %v", err)
	}
	if claims.ReservationID != mainVM.ID || claims.WorkflowRunID != 424242 || claims.CommitSHA != mainVM.CommitSHA {
		t.Fatalf("unexpected minted token claims: %+v", claims)
	}

	// Setup script must clean up /run/ra8-ci-hil on exit.
	if !strings.Contains(guestSetupScript("2.338.2", "ra8ci", ""), "/run/ra8-ci-hil") {
		t.Fatal("guestSetupScript missing /run/ra8-ci-hil ExecStopPost scrub")
	}
}
