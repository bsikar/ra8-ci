// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

func createSizedPrivateFile(t *testing.T, dir, name string, size int64) string {
	t.Helper()
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("t")); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMaxTerraformBinaryBytesAtLimitAndOnePast(t *testing.T) {
	dir := t.TempDir()
	atLimit := createSizedPrivateFile(t, dir, "tofu-at", maxTerraformBinaryBytes)
	digest, err := fileSHA256(atLimit, maxTerraformBinaryBytes)
	if err != nil || len(digest) != 64 {
		t.Fatalf("binary of %d bytes: digest=%q err=%v", maxTerraformBinaryBytes, digest, err)
	}

	onePast := createSizedPrivateFile(t, dir, "tofu-over", maxTerraformBinaryBytes+1)
	_, err = fileSHA256(onePast, maxTerraformBinaryBytes)
	if err == nil || err.Error() != "file is not a bounded regular file" {
		t.Fatalf("binary of %d bytes got %v, want bounded-file refusal", maxTerraformBinaryBytes+1, err)
	}
}

func TestMaxTerraformPlanBytesAtLimitAndOnePast(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "workspace")
	if err := secureDirectory(workspace); err != nil {
		t.Fatal(err)
	}
	atLimit := createSizedPrivateFile(t, workspace, "plan-at.tfplan", maxTerraformPlanBytes)
	if err := requirePrivateFileInside(workspace, atLimit, maxTerraformPlanBytes); err != nil {
		t.Fatalf("plan of %d bytes refused by workspace check: %v", maxTerraformPlanBytes, err)
	}
	digest, err := fileSHA256(atLimit, maxTerraformPlanBytes)
	if err != nil {
		t.Fatalf("plan digest at %d bytes failed: %v", maxTerraformPlanBytes, err)
	}
	if err := requireApprovedPlan(atLimit, digest); err != nil {
		t.Fatalf("approved plan of %d bytes refused: %v", maxTerraformPlanBytes, err)
	}

	onePast := createSizedPrivateFile(t, workspace, "plan-over.tfplan", maxTerraformPlanBytes+1)
	err = requirePrivateFileInside(workspace, onePast, maxTerraformPlanBytes)
	if err == nil || err.Error() != "Terraform file must be private, bounded, and regular" {
		t.Fatalf("plan of %d bytes got %v, want private/bounded refusal", maxTerraformPlanBytes+1, err)
	}
	err = requireApprovedPlan(onePast, digest)
	if err == nil || !strings.Contains(err.Error(), "file is not a bounded regular file") {
		t.Fatalf("approved plan check at %d bytes got %v, want bounded-file refusal", maxTerraformPlanBytes+1, err)
	}
}

func TestMaxTerraformStateBytesAndCredentialLiteralOnePast(t *testing.T) {
	buf := &boundedTerraformBuffer{limit: maxTerraformStateBytes}
	if n, err := buf.Write(bytes.Repeat([]byte("s"), maxTerraformStateBytes)); err != nil || n != maxTerraformStateBytes {
		t.Fatalf("state buffer write of %d bytes: n=%d err=%v", maxTerraformStateBytes, n, err)
	}
	overBuf := &boundedTerraformBuffer{limit: maxTerraformStateBytes}
	if _, err := overBuf.Write(bytes.Repeat([]byte("s"), maxTerraformStateBytes+1)); err == nil || err.Error() != "Terraform output limit exceeded" {
		t.Fatalf("state buffer write of %d bytes got %v", maxTerraformStateBytes+1, err)
	}

	vm := agreedVM()
	base := nestedRunnerState(runnerAttributes(vm))
	overState := append(append([]byte{}, base...), bytes.Repeat([]byte(" "), (maxTerraformStateBytes+1)-len(base))...)
	if _, err := terraformStateHasRunner(overState, vm); err == nil || !strings.Contains(err.Error(), "exceeds its bound") {
		t.Fatalf("state of %d bytes got %v, want exceeds-bound refusal", maxTerraformStateBytes+1, err)
	}

	dir := t.TempDir()
	if _, err := readRegularFile(createSizedPrivateFile(t, dir, "key-at", maxClientKeyBytes), maxClientKeyBytes, true); err != nil {
		t.Fatalf("client key at %d bytes refused: %v", maxClientKeyBytes, err)
	}
	if _, err := readRegularFile(createSizedPrivateFile(t, dir, "key-over", maxClientKeyBytes+1), maxClientKeyBytes, true); err == nil {
		t.Fatalf("client key at %d bytes accepted", maxClientKeyBytes+1)
	}
	if _, err := readRegularFile(createSizedPrivateFile(t, dir, "ca-at", maxServerCABundleBytes), maxServerCABundleBytes, false); err != nil {
		t.Fatalf("CA bundle at %d bytes refused: %v", maxServerCABundleBytes, err)
	}
	if _, err := readRegularFile(createSizedPrivateFile(t, dir, "ca-over", maxServerCABundleBytes+1), maxServerCABundleBytes, false); err == nil {
		t.Fatalf("CA bundle at %d bytes accepted", maxServerCABundleBytes+1)
	}
}
