// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
)

const (
	checkoutRootEnv  = "RA8_CI_CHECKOUT"
	firmwareRootName = "RA8_CI_FIRMWARE_ROOT"
)

func findCheckoutRoot() (string, error) {
	if value, set := os.LookupEnv(checkoutRootEnv); set {
		return resolveCheckoutRoot(checkoutRootEnv, value)
	}
	if envnames.Get("FIRMWARE_ROOT") != "" {
		return findFirmwareRoot()
	}
	if out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output(); err == nil {
		discovered := strings.TrimSpace(string(out))
		if discovered != "" {
			return resolveCheckoutRoot(checkoutRootEnv, discovered)
		}
	}
	return "", fmt.Errorf("configure %s with the absolute path of a Git checkout (or run from inside a Git repository)", checkoutRootEnv)
}

// findFirmwareRoot resolves the target firmware checkout root directory.
// The HIL commands read examples/.../hil.conf from that checkout,
// which is no longer the repository ra8-ci sits in. The operator therefore
// names it with RA8_CI_FIRMWARE_ROOT; the pre-rename RA8_CI_FIRMWARE_ROOT
// remains accepted as a deprecated alias.
func findFirmwareRoot() (string, error) {
	value := envnames.Get("FIRMWARE_ROOT")
	if strings.TrimSpace(value) == "" {
		return "", errors.New("set RA8_CI_FIRMWARE_ROOT (RA8_CI_FIRMWARE_ROOT is accepted) naming a target checkout with an examples directory")
	}
	resolved, err := resolveCheckoutRoot(firmwareRootName, value)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(filepath.Join(resolved, "examples"))
	if err != nil || !info.IsDir() {
		return "", errors.New("RA8_CI_FIRMWARE_ROOT has no examples directory")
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
