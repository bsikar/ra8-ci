// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

func TestInitScaffoldsCrossPlatformSmokeAndMinimalContainerController(t *testing.T) {
	root := t.TempDir()
	var out, errBuf bytes.Buffer
	if rc := initCommand(context.Background(), []string{"--dir", root}, &out, &errBuf); rc != 0 {
		t.Fatalf("initCommand rc = %d, stderr=%s", rc, errBuf.String())
	}

	// Verify tasks.json includes linux, darwin, windows and passes catalog validation.
	tasksRaw, err := os.ReadFile(filepath.Join(root, ".ra8-ci", "tasks.json"))
	if err != nil {
		t.Fatalf("read tasks.json: %v", err)
	}
	if _, err := catalog.CanonicalDigest(tasksRaw); err != nil {
		t.Fatalf("default tasks.json failed catalog validation: %v", err)
	}
	var catDoc struct {
		Tasks []struct {
			Name string   `json:"name"`
			OS   []string `json:"os"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal(tasksRaw, &catDoc); err != nil {
		t.Fatalf("unmarshal tasks.json: %v", err)
	}
	if len(catDoc.Tasks) != 1 || catDoc.Tasks[0].Name != "smoke" {
		t.Fatalf("unexpected tasks: %+v", catDoc.Tasks)
	}
	osSet := map[string]bool{}
	for _, goos := range catDoc.Tasks[0].OS {
		osSet[goos] = true
	}
	for _, want := range []string{"linux", "darwin", "windows"} {
		if !osSet[want] {
			t.Fatalf("smoke task missing OS %q; got %v", want, catDoc.Tasks[0].OS)
		}
	}

	// Verify minimal container controller.example.json omits OpenBao/Terraform/SeaweedFS boilerplate and uses pinned listener 2.336.0.
	ctrlRaw, err := os.ReadFile(filepath.Join(root, ".ra8-ci", "controller.example.json"))
	if err != nil {
		t.Fatalf("read controller.example.json: %v", err)
	}
	var ctrlMap map[string]any
	if err := json.Unmarshal(ctrlRaw, &ctrlMap); err != nil {
		t.Fatalf("unmarshal controller.example.json: %v", err)
	}
	if ctrlMap["provider"] != "container" {
		t.Fatalf("provider = %v, want container", ctrlMap["provider"])
	}
	for _, forbidden := range []string{"openbao_kv_mount", "openbao_secret_path", "terraform_binary_path", "terraform_version", "state_backend", "wrapper_home"} {
		if _, exists := ctrlMap[forbidden]; exists {
			t.Fatalf("minimal container controller.example.json should not include %q", forbidden)
		}
	}
	rp, _ := ctrlMap["runner_package"].(map[string]any)
	if rp["listener_version"] != "2.336.0" {
		t.Fatalf("listener_version = %v, want 2.336.0", rp["listener_version"])
	}

	// Verify optional --with-terraform syncs OpenTofu 1.13.0 and listener 2.336.0.
	out.Reset()
	errBuf.Reset()
	if rc := initCommand(context.Background(), []string{"--dir", root, "--force", "--with-terraform"}, &out, &errBuf); rc != 0 {
		t.Fatalf("init --with-terraform rc = %d, stderr=%s", rc, errBuf.String())
	}
	tfRaw, err := os.ReadFile(filepath.Join(root, ".ra8-ci", "controller.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tfMap map[string]any
	if err := json.Unmarshal(tfRaw, &tfMap); err != nil {
		t.Fatal(err)
	}
	if tfMap["terraform_version"] != "1.13.0" {
		t.Fatalf("terraform_version = %v, want 1.13.0", tfMap["terraform_version"])
	}
	rpTF, _ := tfMap["runner_package"].(map[string]any)
	if rpTF["listener_version"] != "2.336.0" {
		t.Fatalf("terraform listener_version = %v, want 2.336.0", rpTF["listener_version"])
	}

	// Verify init --help exits 0 and prints flags.
	out.Reset()
	errBuf.Reset()
	if rc := initCommand(context.Background(), []string{"--help"}, &out, &errBuf); rc != 0 {
		t.Fatalf("init --help rc = %d, want 0", rc)
	}
	if !strings.Contains(errBuf.String(), "-force") {
		t.Fatalf("init --help stderr = %q, want -force", errBuf.String())
	}
}
