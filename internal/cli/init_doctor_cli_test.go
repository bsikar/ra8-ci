// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitAndDoctorFlow(t *testing.T) {
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	for _, k := range []string{
		"BENCHCI_CATALOG_FILE", "RA8CI_CATALOG_FILE",
		"BENCHCI_CATALOG_SHA256", "RA8CI_CATALOG_SHA256",
		"BENCHCI_CHECKOUT", "BENCHCI_FIRMWARE_ROOT", "RA8CI_FIRMWARE_ROOT",
	} {
		if prev, had := os.LookupEnv(k); had {
			t.Cleanup(func() { os.Setenv(k, prev) })
			os.Unsetenv(k)
		} else {
			t.Cleanup(func() { os.Unsetenv(k) })
		}
	}
	t.Chdir(root)

	// Doctor fails before init because no catalog exists.
	var dOut, dErr bytes.Buffer
	if rc := doctorCommand(context.Background(), nil, &dOut, &dErr); rc != 1 {
		t.Fatalf("doctor before init rc = %d, want 1", rc)
	}

	// Init creates .benchci/{tasks.json,sha256.txt,deployment.yaml,controller.example.json}.
	var iOut, iErr bytes.Buffer
	if rc := initCommand(context.Background(), nil, &iOut, &iErr); rc != 0 {
		t.Fatalf("init rc = %d, stderr=%s", rc, iErr.String())
	}
	// Second init without --force refuses to overwrite.
	iOut.Reset()
	iErr.Reset()
	if rc := initCommand(context.Background(), nil, &iOut, &iErr); rc != 1 {
		t.Fatalf("second init without --force rc = %d, want 1", rc)
	}
	// With --force it succeeds.
	iOut.Reset()
	iErr.Reset()
	if rc := initCommand(context.Background(), []string{"--force"}, &iOut, &iErr); rc != 0 {
		t.Fatalf("init --force rc = %d, stderr=%s", rc, iErr.String())
	}

	// Doctor succeeds after init and outputs valid JSON with container provider listed.
	dOut.Reset()
	dErr.Reset()
	if rc := doctorCommand(context.Background(), []string{"--json"}, &dOut, &dErr); rc != 0 {
		t.Fatalf("doctor --json after init rc = %d, out=%s err=%s", rc, dOut.String(), dErr.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(dOut.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if !rep.OK {
		t.Fatalf("doctor report not OK: %+v", rep)
	}
	foundContainer := false
	for _, c := range rep.Checks {
		if c.Name == "providers" && strings.Contains(c.Detail, "container") {
			foundContainer = true
		}
	}
	if !foundContainer {
		t.Fatalf("doctor providers did not list built-in container driver: %+v", rep.Checks)
	}

	// Check custom lookPath report builder.
	repWarn := buildDoctorReport(func(string) (string, error) { return "", errors.New("missing") })
	if !repWarn.OK {
		t.Fatalf("missing optional tools made doctor fail: %+v", repWarn)
	}
	_ = filepath.Join(root, ".benchci", "tasks.json")
}
