// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/bsikar/ra8ci/internal/mtls"
)

// checkProxmoxCAFile validates the Proxmox cluster CA bundle with the same
// authority check the Go client uses, before any OpenTofu child is given it
// as SSL_CERT_FILE.
func checkProxmoxCAFile(file string, now time.Time) error {
	if !filepath.IsAbs(file) {
		return errors.New("Proxmox CA file must be an absolute path")
	}
	bundle, err := readRegularFile(file, maxServerCABundleBytes, false)
	if err != nil {
		return errors.New("Proxmox CA file must be a bounded regular file")
	}
	if _, err := mtls.ServerAuthorities(bundle, now); err != nil {
		return fmt.Errorf("Proxmox CA file holds no usable authority: %w", err)
	}
	return nil
}

// providerTrustEnvironment pins the Proxmox CA via SSL_CERT_FILE on Linux
// because the Proxmox provider has no CA option. In direct AppRole mode it
// also sets VAULT_CACERT because SSL_CERT_FILE replaces the system roots; in
// wrapper mode the wrapper configures OpenBao trust itself. Init is left alone
// so provider registry downloads keep the system roots.
func providerTrustEnvironment(config TerraformConfig, goos string, args []string) []string {
	if goos != "linux" || config.ProxmoxCAFile == "" || len(args) == 0 || args[0] == "init" {
		return nil
	}
	if config.CommandWrapper != "" {
		return []string{"SSL_CERT_FILE=" + config.ProxmoxCAFile}
	}
	return []string{
		"SSL_CERT_FILE=" + config.ProxmoxCAFile,
		"VAULT_CACERT=" + config.AppRole.CAFile,
	}
}
