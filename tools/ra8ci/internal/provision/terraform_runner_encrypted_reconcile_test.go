// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/store"
)

func TestReconcilePullsDecryptedOpenTofuState(t *testing.T) {
	identity := reservedIdentity()
	vm := reservedVM(identity)
	vm.WorkflowRunID = 12345
	identity.RunID = "0000000000003039"
	vm.TemplateName = "ra8-lab-debian-template"
	vm.TemplateDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	vm.CurrentOperationID = identity.CreationOperationID
	vm.UnknownOutcome = true

	decryptedJSON, err := json.Marshal(map[string]any{
		"version":           4,
		"serial":            1,
		"lineage":           "c6d2f891-9f84-7763-f15e-3c8dce9e25f5",
		"terraform_version": "1.13.0",
		"resources": []any{map[string]any{
			"type": "proxmox_virtual_environment_vm",
			"name": "runner",
			"instances": []any{map[string]any{
				"attributes": map[string]any{
					"vm_id":       vm.VMID,
					"name":        vm.Name,
					"description": runnerMarker(vm),
				},
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	encryptedEnvelope := []byte(`{"serial":1,"lineage":"c6d2f891-9f84-7763-f15e-3c8dce9e25f5","encryption_version":"v0","encrypted_data":"AA==","meta":{}}`)
	wantDigest := sha256.Sum256(encryptedEnvelope)

	pullPayloadFile := filepath.Join(t.TempDir(), "decrypted.json")
	if err := os.WriteFile(pullPayloadFile, decryptedJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	recorder := terraformStandIn(t, `if [ "$1" = "state" ] && [ "$2" = "pull" ]; then cat "`+pullPayloadFile+`"; fi`)
	runnerEnvironment := filepath.Join(t.TempDir(), "ra8ci-runner")
	if err := os.MkdirAll(runnerEnvironment, 0o700); err != nil {
		t.Fatal(err)
	}
	recorder.config.EnvironmentDirectory = runnerEnvironment
	recorder.runtime.config.EnvironmentDirectory = runnerEnvironment

	ledger := &interruptedRunnerLedger{
		vm: vm,
		op: store.RunnerVMOperation{
			ID:                      identity.CreationOperationID,
			RunnerVMID:              identity.ReservationID,
			Kind:                    "clone",
			Status:                  "unresolved",
			Generation:              1,
			ProviderKind:            "terraform",
			PlanSHA256:              strings.Repeat("b", 64),
			StateIdentitySHA256:     terraformRunnerStateIdentity(vm.ID),
			TerraformApplyStartedAt: &vm.CreatedAt,
		},
		state: encryptedEnvelope,
	}
	observer := &interruptedRunnerObserver{gets: 1}
	keys := mustKeys(t)
	config := reviewedConfig(t)
	config.ModuleDirectory = t.TempDir()
	runtime := &interruptedRunnerRuntime{t: t, recorder: recorder}
	provisioner, err := NewTerraformRunnerProvisioner(runtime, ledger, observer, keys, config)
	if err != nil {
		t.Fatal(err)
	}

	result, err := provisioner.Reconcile(context.Background(), identity.CreationOperationID, identity, "clone", "")
	if err != nil {
		t.Fatalf("reconcile encrypted OpenTofu state: %v", err)
	}
	if result.TerraformEvidence == nil || result.TerraformEvidence.Outcome != "succeeded" ||
		!result.TerraformEvidence.StateHasVM || result.TerraformEvidence.VMAbsent ||
		result.TerraformEvidence.ReconciliationSHA256 != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("unexpected reconciliation evidence: %+v", result.TerraformEvidence)
	}
	argsRaw, err := os.ReadFile(filepath.Join(recorder.record, "args"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(argsRaw), "state\npull") {
		t.Fatalf("expected state pull invocation, args=%q", string(argsRaw))
	}
}
