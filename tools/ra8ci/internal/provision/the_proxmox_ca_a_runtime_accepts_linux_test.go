// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

//go:build linux

package provision

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeProxmoxCA(t *testing.T, bundle []byte) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "proxmox-ca.pem")
	if err := os.WriteFile(file, bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestARuntimeWithALiveProxmoxCAOpens(t *testing.T) {
	config := trustedRuntimeConfig(t)
	now := time.Now()
	config.ProxmoxCAFile = writeProxmoxCA(t,
		authorityPEM(t, caTemplateAt(1, now.Add(-time.Hour), now.Add(24*time.Hour))))
	runtime := trustedRuntime(t, config)
	if runtime.config.ProxmoxCAFile != config.ProxmoxCAFile {
		t.Fatalf("runtime kept ProxmoxCAFile %q; want %q",
			runtime.config.ProxmoxCAFile, config.ProxmoxCAFile)
	}
}

func TestARuntimeWithoutAProxmoxCAStillOpens(t *testing.T) {
	trustedRuntime(t, trustedRuntimeConfig(t))
}

func TestAProxmoxCARuntimeRefusals(t *testing.T) {
	now := time.Now()
	leafTemplate := caTemplateAt(3, now.Add(-time.Hour), now.Add(24*time.Hour))
	leafTemplate.IsCA = false
	leafTemplate.KeyUsage = x509.KeyUsageDigitalSignature

	cases := []struct {
		name string
		file string
		want string
	}{
		{
			name: "relative path",
			file: "proxmox-ca.pem",
			want: "Proxmox CA file must be an absolute path",
		},
		{
			name: "absent file",
			file: filepath.Join(t.TempDir(), "absent.pem"),
			want: "Proxmox CA file must be a bounded regular file",
		},
		{
			name: "directory instead of file",
			file: t.TempDir(),
			want: "Proxmox CA file must be a bounded regular file",
		},
		{
			name: "expired CA only",
			file: writeProxmoxCA(t, authorityPEM(t, caTemplateAt(2, now.Add(-72*time.Hour), now.Add(-time.Hour)))),
			want: "Proxmox CA file holds no usable authority",
		},
		{
			name: "not a CA certificate",
			file: writeProxmoxCA(t, authorityPEM(t, leafTemplate)),
			want: "Proxmox CA file holds no usable authority",
		},
	}
	for _, testCase := range cases {
		config := trustedRuntimeConfig(t)
		config.ProxmoxCAFile = testCase.file
		refusedRuntime(t, testCase.name, config, testCase.want)
	}
}
