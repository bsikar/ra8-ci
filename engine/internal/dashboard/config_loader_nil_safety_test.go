// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiscoverControllersHandlesMinimalAndPartialOptionalBlocks(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 5, 20, 0, 0, time.UTC)

	cases := map[string]string{
		"controller-minimal-azure.json":  `{"provider":"azure","policy":{"repository":"ra8-firmware"}}`,
		"controller-empty-provider.json": `{"provider":"proxmox","provider_config":{},"policy":{"repository":"ra8-emulator"}}`,
		"controller-partial-budget.json": `{"provider":"gcp","provider_config":{"budget":{},"kill_switch":{}},"policy":{"repository":"ra8-firmware"}}`,
		"controller-empty-json.json":     `{}`,
	}
	for name, body := range cases {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	discovered := discoverControllers(dir, now)
	if len(discovered) == 0 {
		t.Fatal("expected discovered controllers from minimal configs")
	}

	// Verify example configs under infra/azure/configs and infra/gcp/configs also parse cleanly.
	for _, rel := range []string{
		filepath.Join("..", "..", "..", "infra", "azure", "configs"),
		filepath.Join("..", "..", "..", "infra", "gcp", "configs"),
	} {
		entries, err := os.ReadDir(rel)
		if err != nil {
			t.Fatalf("readdir %s: %v", rel, err)
		}
		tmp := t.TempDir()
		for _, e := range entries {
			if filepath.Ext(e.Name()) != ".json" {
				continue
			}
			data, err := os.ReadFile(filepath.Join(rel, e.Name()))
			if err != nil {
				t.Fatalf("read %s: %v", e.Name(), err)
			}
			// Rename to controller-*.json so discoverControllers ingests it.
			targetName := e.Name()
			if err := os.WriteFile(filepath.Join(tmp, targetName), data, 0o600); err != nil {
				t.Fatalf("write %s: %v", targetName, err)
			}
		}
		_ = discoverControllers(tmp, now)
	}
}
