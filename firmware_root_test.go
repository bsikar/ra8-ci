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
	t.Setenv("RA8CI_FIRMWARE_ROOT", root)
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

// TestFirmwareRootAliasAndPrecedence proves the deprecated RA8CI_FIRMWARE_ROOT
// alias resolves and the authoritative BENCHCI_FIRMWARE_ROOT wins when both are
// set.
func TestFirmwareRootAliasAndPrecedence(t *testing.T) {
	root := t.TempDir()
	if output, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, output)
	}
	if err := os.Mkdir(filepath.Join(root, "examples"), 0700); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENCHCI_FIRMWARE_ROOT", "")
	t.Setenv("RA8CI_FIRMWARE_ROOT", root)
	if got, err := findFirmwareRoot(); err != nil || got != resolved {
		t.Fatalf("alias findFirmwareRoot() = %q, %v, want %q", got, err, resolved)
	}
	other := t.TempDir()
	if output, err := exec.Command("git", "init", "--quiet", other).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, output)
	}
	if err := os.Mkdir(filepath.Join(other, "examples"), 0700); err != nil {
		t.Fatal(err)
	}
	resolvedOther, err := filepath.EvalSymlinks(other)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENCHCI_FIRMWARE_ROOT", other)
	if got, err := findFirmwareRoot(); err != nil || got != resolvedOther {
		t.Fatalf("precedence findFirmwareRoot() = %q, %v, want %q", got, err, resolvedOther)
	}
}
