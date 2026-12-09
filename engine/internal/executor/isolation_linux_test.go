//go:build linux && integration

package executor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

func TestReservationIsolation(t *testing.T) {
	if os.Getenv("RA8_CI_TEST_SANDBOX") != "1" {
		t.Skip("RA8_CI_TEST_SANDBOX=1 runs the installed Linux launcher")
	}
	root, worker := t.TempDir(), t.TempDir()
	key := filepath.Join(worker, "worker.key")
	if err := os.WriteFile(key, []byte("synthetic worker identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckIsolation(root, key, ""); err != nil {
		t.Fatal(err)
	}
	if err := CheckIsolation(root, filepath.Join(root, "worker.key"), ""); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("key path in workspace: %v", err)
	}
	toolchain := t.TempDir()
	bin := filepath.Join(toolchain, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(bin, "fixture-tool")
	toolContents := "#!/bin/sh\nprintf 'pinned tool'\n"
	if err := os.WriteFile(tool, []byte(toolContents), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckIsolation(root, key, toolchain); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(worker, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckIsolation(root, key, worker); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("key path in toolchain directory: %v", err)
	}
	t.Setenv("RA8_CI_TEST_PRIVATE_MARKER", "synthetic environment value")
	script := []byte("set -eu\n" +
		"test ! -r \"$1\"\n" +
		"test -z \"$" + "{RA8_CI_TEST_PRIVATE_MARKER+x}\"\n" +
		"test \"$PWD\" = /workspace\n" +
		"test -z \"$(ls -A /sys 2>/dev/null || true)\"\n" +
		"fixture-tool > task-output.txt\n" +
		"if (printf changed >> /opt/ra8-ci-tools/bin/fixture-tool) 2>/dev/null; then exit 1; fi\n")
	if err := os.WriteFile(filepath.Join(root, "task.sh"), script, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	outcome, err := runStep(ctx, root, nil, catalog.Step{Name: "build", Program: "bash", Args: []string{"task.sh", key}},
		io.Discard, os.Stderr, time.Second, &sandboxConfig{toolchain: toolchain})
	if err != nil || outcome.ExitCode != 0 {
		t.Fatalf("isolated step failed: %+v, %v", outcome, err)
	}
	output, err := os.ReadFile(filepath.Join(root, "task-output.txt"))
	if err != nil || string(output) != "pinned tool" {
		t.Fatalf("isolated checkout write: %q, %v", output, err)
	}
}
