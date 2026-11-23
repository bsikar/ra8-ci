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

const (
	firmwareRootEnv = "RA8CI_FIRMWARE_ROOT"
	checkoutRootEnv = "BENCHCI_CHECKOUT"
)

func findCheckoutRoot() (string, error) {
	if value, set := os.LookupEnv(checkoutRootEnv); set {
		return resolveCheckoutRoot(checkoutRootEnv, value)
	}
	if os.Getenv(firmwareRootEnv) != "" {
		return findFirmwareRoot()
	}
	return "", fmt.Errorf("configure %s with the absolute path of a Git checkout", checkoutRootEnv)
}

// findFirmwareRoot resolves the ra8-firmware checkout root directory.
// The HIL commands read examples/.../hil.conf from the ra8-firmware checkout,
// which is no longer the repository ra8ci sits in. The operator therefore names
// it with RA8CI_FIRMWARE_ROOT.
func findFirmwareRoot() (string, error) {
	value := os.Getenv(firmwareRootEnv)
	if strings.TrimSpace(value) == "" {
		return "", errors.New("ra8ci requires RA8CI_FIRMWARE_ROOT naming an ra8-firmware checkout")
	}
	resolved, err := resolveCheckoutRoot(firmwareRootEnv, value)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(filepath.Join(resolved, "examples"))
	if err != nil || !info.IsDir() {
		return "", errors.New("RA8CI_FIRMWARE_ROOT has no examples directory")
	}
	return resolved, nil
}

func resolveCheckoutRoot(name, value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("%s must be a non-empty path without surrounding whitespace", name)
	}
	if !filepath.IsAbs(value) {
		return "", fmt.Errorf("%s must be an absolute path", name)
	}
	resolved, err := filepath.EvalSymlinks(value)
	if err != nil {
		return "", fmt.Errorf("%s is unreadable: %w", name, err)
	}
	if _, err := os.Stat(filepath.Join(resolved, ".git")); err != nil {
		return "", fmt.Errorf("%s is not a git checkout: %w", name, err)
	}
	return resolved, nil
}
