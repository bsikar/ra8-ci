// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestConfiguredCheckoutWithoutFirmwareExamples(t *testing.T) {
	root := t.TempDir()
	if output, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, output)
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(firmwareRootEnv, root)
	t.Setenv(checkoutRootEnv, root)
	if got, err := findCheckoutRoot(); err != nil || got != resolved {
		t.Fatalf("findCheckoutRoot() = %q, %v, want %q", got, err, resolved)
	}
	if _, err := findFirmwareRoot(); err == nil {
		t.Fatal("HIL firmware checkout accepted a repository without an examples directory")
	}
	if err := os.Mkdir(filepath.Join(root, "examples"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(checkoutRootEnv, "relative")
	if _, err := findCheckoutRoot(); err == nil {
		t.Fatal("relative checkout path fell back to the firmware checkout")
	}
}
