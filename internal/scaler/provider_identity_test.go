// SPDX-License-Identifier: MIT

package scaler

import (
	"testing"

	"benchci/internal/store"
)

func TestReservationIdentityUsesApprovedProviderName(t *testing.T) {
	cfg := Options{
		ScaleSetID: 1, VMIDs: []int{370}, VMNames: map[int]string{370: "isolated-worker"},
		Node: "node", Pool: "disposable", Storage: "storage",
		TemplateVMID: 371, TemplateName: "guest-template", TemplateDigest: "fixture",
	}
	handler := &Handler{config: cfg}
	vm := store.RunnerVM{RunnerVMInput: store.RunnerVMInput{
		ScaleSetID: 1, VMID: 370, Name: "isolated-worker", Node: cfg.Node,
		Pool: cfg.Pool, Storage: cfg.Storage, TemplateVMID: cfg.TemplateVMID,
		TemplateName: cfg.TemplateName, TemplateDigest: cfg.TemplateDigest,
	}}
	if identity, err := handler.identity(vm); err != nil || identity.Name != "isolated-worker" {
		t.Fatalf("approved provider identity = %v, %v", identity, err)
	}
	vm.Name = "different-worker"
	if _, err := handler.identity(vm); err == nil {
		t.Fatal("reservation with a different VM name was accepted")
	}
}
