// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const firmwareRootEnv = "RA8CI_FIRMWARE_ROOT"

// findFirmwareRoot resolves the ra8-firmware checkout root directory.
// The HIL commands read examples/.../hil.conf from the ra8-firmware checkout,
// which is no longer the repository ra8ci sits in. The operator therefore names
// it with RA8CI_FIRMWARE_ROOT.
func findFirmwareRoot() (string, error) {
	value := os.Getenv(firmwareRootEnv)
	if strings.TrimSpace(value) == "" {
		return "", errors.New("ra8ci hil requires RA8CI_FIRMWARE_ROOT naming an ra8-firmware checkout")
	}
	if strings.TrimSpace(value) != value {
		return "", errors.New("RA8CI_FIRMWARE_ROOT must not carry surrounding whitespace")
	}
	if !filepath.IsAbs(value) {
		return "", errors.New("RA8CI_FIRMWARE_ROOT must be an absolute path")
	}
	resolved, err := filepath.EvalSymlinks(value)
	if err != nil {
		return "", fmt.Errorf("RA8CI_FIRMWARE_ROOT is unreadable: %w", err)
	}
	if _, err := os.Stat(filepath.Join(resolved, ".git")); err != nil {
		return "", fmt.Errorf("RA8CI_FIRMWARE_ROOT is not a git checkout: %w", err)
	}
	info, err := os.Stat(filepath.Join(resolved, "examples"))
	if err != nil || !info.IsDir() {
		return "", errors.New("RA8CI_FIRMWARE_ROOT has no examples directory")
	}
	return resolved, nil
}
