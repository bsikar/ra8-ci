// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"path/filepath"
	"slices"
	"testing"
)

func linuxTrustConfig() TerraformConfig {
	return TerraformConfig{
		ProxmoxCAFile: filepath.Join(string(filepath.Separator), "trust", "proxmox-ca.pem"),
		AppRole:       AppRoleConfig{CAFile: filepath.Join(string(filepath.Separator), "trust", "openbao-ca.pem")},
	}
}

func TestALinuxPlanTrustsTheProxmoxCAAndKeepsOpenBaosOwn(t *testing.T) {
	cfg := linuxTrustConfig()
	got := providerTrustEnvironment(cfg, "linux", []string{"plan", "-input=false"})
	want := []string{
		"SSL_CERT_FILE=" + cfg.ProxmoxCAFile,
		"VAULT_CACERT=" + cfg.AppRole.CAFile,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("linux plan got %v; want %v", got, want)
	}
}

func TestEveryLinuxCommandButInitGetsTheTrust(t *testing.T) {
	cfg := linuxTrustConfig()
	for _, args := range [][]string{
		{"plan"},
		{"apply", "x.tfplan"},
		{"state", "pull"},
	} {
		got := providerTrustEnvironment(cfg, "linux", args)
		if got == nil || len(got) != 2 {
			t.Fatalf("command %v got %v; want two provider trust variables", args, got)
		}
	}
}

func TestInitKeepsTheSystemTrustStore(t *testing.T) {
	cfg := linuxTrustConfig()
	if got := providerTrustEnvironment(cfg, "linux", []string{"init", "-input=false"}); got != nil {
		t.Fatalf("init was given %v; want the system trust store left alone", got)
	}
}

func TestOnlyLinuxIsGivenTheTrust(t *testing.T) {
	cfg := linuxTrustConfig()
	for _, goos := range []string{"darwin", "windows"} {
		if got := providerTrustEnvironment(cfg, goos, []string{"plan"}); got != nil {
			t.Fatalf("%s was given %v; want only linux to receive provider trust", goos, got)
		}
	}
}

func TestWrappedLinuxCommandGetsProxmoxCAWithoutOverridingOpenBao(t *testing.T) {
	cfg := linuxTrustConfig()
	cfg.CommandWrapper = filepath.Join(string(filepath.Separator), "wrapper")
	got := providerTrustEnvironment(cfg, "linux", []string{"plan"})
	want := []string{"SSL_CERT_FILE=" + cfg.ProxmoxCAFile}
	if !slices.Equal(got, want) {
		t.Fatalf("wrapped linux plan got %v; want %v", got, want)
	}
	if got := providerTrustEnvironment(cfg, "darwin", []string{"plan"}); got != nil {
		t.Fatalf("wrapped darwin plan got %v; want nil", got)
	}
}

func TestNoProxmoxCAMeansNoChange(t *testing.T) {
	cfg := linuxTrustConfig()
	cfg.ProxmoxCAFile = ""
	if got := providerTrustEnvironment(cfg, "linux", []string{"plan"}); got != nil {
		t.Fatalf("unconfigured Proxmox CA was given %v; want no change", got)
	}
}

func TestNoArgumentsMeansNoChange(t *testing.T) {
	cfg := linuxTrustConfig()
	if got := providerTrustEnvironment(cfg, "linux", nil); got != nil {
		t.Fatalf("empty arguments got %v; want no change", got)
	}
}
