// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTerraformSessionInitSerializesAndCachesPerReservation(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("shell fixture requires POSIX /bin/sh")
	}
	tmp := t.TempDir()
	envDir := filepath.Join(tmp, "env")
	stateDir := filepath.Join(tmp, "state")
	pluginDir := filepath.Join(tmp, "plugins")
	countFile := filepath.Join(tmp, "init.count")
	activeFile := filepath.Join(tmp, "init.active")
	overlapFile := filepath.Join(tmp, "init.overlap")
	for _, dir := range []string{envDir, stateDir, pluginDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	lockPath := filepath.Join(envDir, ".terraform.lock.hcl")
	if err := os.WriteFile(lockPath, []byte("lock-v1\n"), 0o600); err != nil {
		t.Fatalf("write lockfile: %v", err)
	}

	fakeTofu := filepath.Join(tmp, "tofu")
	script := `#!/bin/sh
set -eu
if [ "${1:-}" = "init" ]; then
  if ! mkdir "` + activeFile + `" 2>/dev/null; then
    echo "overlap" > "` + overlapFile + `"
  fi
  sleep 0.05
  mkdir -p "$TF_DATA_DIR/providers"
  printf '{}' > "$TF_DATA_DIR/terraform.tfstate"
  echo "1" >> "` + countFile + `"
  rmdir "` + activeFile + `" 2>/dev/null || true
fi
exit 0
`
	if err := os.WriteFile(fakeTofu, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake tofu: %v", err)
	}

	rt := &TerraformRuntime{
		config: TerraformConfig{
			BinaryPath:           fakeTofu,
			Version:              "1.13.0",
			EnvironmentDirectory: envDir,
			StateDirectory:       stateDir,
			PluginCacheDirectory: pluginDir,
			OperationTimeout:     30 * time.Second,
			Backend: HTTPBackendConfig{
				ServerURL: "https://127.0.0.1:8443",
			},
		},
	}

	makeSession := func(resID string) *TerraformSession {
		ws := filepath.Join(stateDir, resID)
		tfData := filepath.Join(ws, "tfdata")
		if err := os.MkdirAll(tfData, 0o700); err != nil {
			t.Fatalf("mkdir tfdata: %v", err)
		}
		return &TerraformSession{
			runtime:       rt,
			reservationID: resID,
			workspace:     ws,
			environment: []string{
				"PATH=/usr/bin:/bin",
				"TF_DATA_DIR=" + tfData,
			},
		}
	}

	// 1. Run 4 distinct reservations concurrently: initMu must prevent overlap.
	resIDs := []string{
		"0195a3f1-7b4d-7000-8000-000000000001",
		"0195a3f1-7b4d-7000-8000-000000000002",
		"0195a3f1-7b4d-7000-8000-000000000003",
		"0195a3f1-7b4d-7000-8000-000000000004",
	}
	var wg sync.WaitGroup
	errs := make([]error, len(resIDs))
	for i, id := range resIDs {
		wg.Add(1)
		go func(idx int, resID string) {
			defer wg.Done()
			errs[idx] = makeSession(resID).Init(context.Background())
		}(i, id)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent Init[%d] failed: %v", i, err)
		}
	}
	if _, err := os.Stat(overlapFile); err == nil {
		t.Fatal("concurrent tofu init invocations overlapped despite initMu")
	}

	readCount := func() int {
		data, err := os.ReadFile(countFile)
		if err != nil {
			t.Fatalf("read count file: %v", err)
		}
		lines := strings.Fields(string(data))
		return len(lines)
	}
	if got := readCount(); got != 4 {
		t.Fatalf("init count after 4 distinct reservations = %d, want 4", got)
	}

	// 2. Repeat Init for an already-initialized reservation (simulating start/stop/destroy)
	// must skip executing tofu init.
	for i := 0; i < 3; i++ {
		if err := makeSession(resIDs[0]).Init(context.Background()); err != nil {
			t.Fatalf("cached Init #%d failed: %v", i, err)
		}
	}
	if got := readCount(); got != 4 {
		t.Fatalf("init count after cached re-init = %d, want 4 ("+strconv.Itoa(got)+")", got)
	}

	// 3. Updating .terraform.lock.hcl must invalidate the cache marker and re-run init.
	if err := os.WriteFile(lockPath, []byte("lock-v2\n"), 0o600); err != nil {
		t.Fatalf("update lockfile: %v", err)
	}
	if err := makeSession(resIDs[0]).Init(context.Background()); err != nil {
		t.Fatalf("re-init after lockfile change failed: %v", err)
	}
	if got := readCount(); got != 5 {
		t.Fatalf("init count after lockfile change = %d, want 5", got)
	}
}
