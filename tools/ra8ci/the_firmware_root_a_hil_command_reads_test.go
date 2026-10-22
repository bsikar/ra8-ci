// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plantFirmwareTree builds the smallest tree findFirmwareRoot accepts and the
// HIL manifest the budget tests name, and points RA8CI_FIRMWARE_ROOT at it.
func plantFirmwareTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatalf("plant .git directory: %v", err)
	}
	manifestDir := filepath.Join(root, "examples", "ek_ra8d2", "hw_pending", "hal_timebase_demo")
	if err := os.MkdirAll(manifestDir, 0o700); err != nil {
		t.Fatalf("plant manifest directory: %v", err)
	}
	manifestPath := filepath.Join(manifestDir, "hil.conf")
	manifest := "HIL_MODE=uart_scrape\n" +
		"HIL_EXPECT=\"hal timebase ms=1000\"\n" +
		"HIL_EXPECT_NEGATIVE=\"HardFault|hw_init_failed|cgc_init failed\"\n" +
		"HIL_TIMEOUT_S=10\n"
	if err := os.WriteFile(manifestPath, []byte(manifest), 0o600); err != nil {
		t.Fatalf("plant hil.conf: %v", err)
	}
	t.Setenv(firmwareRootEnv, root)
	return root
}

func TestAnUnsetFirmwareRootIsRefusedByName(t *testing.T) {
	for name, value := range map[string]string{
		"empty":          "",
		"a single space": " ",
		"a tab":          "\t",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(firmwareRootEnv, value)
			_, err := findFirmwareRoot()
			if err == nil {
				t.Fatal("an unset or whitespace firmware root was accepted")
			}
			if err.Error() != "ra8ci hil requires RA8CI_FIRMWARE_ROOT naming an ra8-firmware checkout" {
				t.Fatalf("refusal = %q, want requires RA8CI_FIRMWARE_ROOT error", err)
			}
		})
	}
}

func TestAFirmwareRootWithSurroundingSpaceIsRefused(t *testing.T) {
	t.Setenv(firmwareRootEnv, " "+t.TempDir())
	_, err := findFirmwareRoot()
	if err == nil {
		t.Fatal("a firmware root with surrounding whitespace was accepted")
	}
	if err.Error() != "RA8CI_FIRMWARE_ROOT must not carry surrounding whitespace" {
		t.Fatalf("refusal = %q, want surrounding whitespace error", err)
	}
}

func TestARelativeFirmwareRootIsRefused(t *testing.T) {
	t.Setenv(firmwareRootEnv, "ra8-firmware")
	_, err := findFirmwareRoot()
	if err == nil {
		t.Fatal("a relative firmware root was accepted")
	}
	if err.Error() != "RA8CI_FIRMWARE_ROOT must be an absolute path" {
		t.Fatalf("refusal = %q, want absolute path error", err)
	}
}

func TestAFirmwareRootThatIsNotACheckoutIsRefused(t *testing.T) {
	t.Setenv(firmwareRootEnv, t.TempDir())
	_, err := findFirmwareRoot()
	if err == nil {
		t.Fatal("a non-checkout firmware root was accepted")
	}
	if !strings.HasPrefix(err.Error(), "RA8CI_FIRMWARE_ROOT is not a git checkout:") {
		t.Fatalf("refusal = %q, want not a git checkout error", err)
	}
}

func TestAFirmwareRootWithNoExamplesIsRefused(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatalf("create .git: %v", err)
	}
	t.Setenv(firmwareRootEnv, root)
	_, err := findFirmwareRoot()
	if err == nil {
		t.Fatal("a firmware root with no examples was accepted")
	}
	if err.Error() != "RA8CI_FIRMWARE_ROOT has no examples directory" {
		t.Fatalf("refusal = %q, want no examples directory error", err)
	}
}

func TestAPlantedFirmwareTreeIsAccepted(t *testing.T) {
	root := plantFirmwareTree(t)
	got, err := findFirmwareRoot()
	if err != nil {
		t.Fatalf("findFirmwareRoot() error = %v", err)
	}
	want, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}
	if got != want {
		t.Fatalf("findFirmwareRoot() = %q, want %q", got, want)
	}
}
