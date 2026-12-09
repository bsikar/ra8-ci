// SPDX-License-Identifier: MIT

package scaler

import (
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestReservationIdentityUsesApprovedProviderName(t *testing.T) {
	cfg := Options{
		ScaleSetID: 1, Provider: "proxmox",
		InstanceIDs:   []string{"370", "inst-01"},
		InstanceNames: map[string]string{"370": "isolated-worker", "inst-01": "opaque-worker"},
		RunnerNames:   map[string]string{"inst-01": "custom-runner-01"},
		Location:      "node", Scope: "disposable", Storage: "storage",
		TemplateID: "371", TemplateName: "guest-template", TemplateDigest: "fixture",
	}
	handler := &Handler{config: cfg}
	vm := store.RunnerVM{RunnerVMInput: store.RunnerVMInput{
		ScaleSetID: 1, Provider: cfg.Provider, InstanceID: "370", Name: "isolated-worker",
		Location: cfg.Location, Scope: cfg.Scope, Storage: cfg.Storage,
		TemplateID: cfg.TemplateID, TemplateName: cfg.TemplateName, TemplateDigest: cfg.TemplateDigest,
	}}
	if identity, err := handler.identity(vm); err != nil || identity.Name != "isolated-worker" || identity.InstanceID != "370" {
		t.Fatalf("approved provider identity = %v, %v", identity, err)
	}
	vmOpaque := store.RunnerVM{RunnerVMInput: store.RunnerVMInput{
		ScaleSetID: 1, Provider: cfg.Provider, InstanceID: "inst-01", Name: "opaque-worker",
		Location: cfg.Location, Scope: cfg.Scope, Storage: cfg.Storage,
		TemplateID: cfg.TemplateID, TemplateName: cfg.TemplateName, TemplateDigest: cfg.TemplateDigest,
	}}
	if identity, err := handler.identity(vmOpaque); err != nil || identity.InstanceID != "inst-01" {
		t.Fatalf("opaque provider identity = %v, %v", identity, err)
	}
	if got := handler.expectedRunnerName("370"); got != "runner-370" {
		t.Fatalf("default runner name = %q, want runner-370", got)
	}
	if got := handler.expectedRunnerName("inst-01"); got != "custom-runner-01" {
		t.Fatalf("custom runner name = %q, want custom-runner-01", got)
	}
	vm.Name = "different-worker"
	if _, err := handler.identity(vm); err == nil {
		t.Fatal("reservation with a different VM name was accepted")
	}
}
