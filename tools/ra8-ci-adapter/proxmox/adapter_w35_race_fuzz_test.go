// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestProxmoxAdapterW35ValidationDoorsAndHelpers(t *testing.T) {
	ctx := context.Background()
	id := testIdentity()
	fc := &fakeCluster{exists: false, tplDigest: testDigest}
	c, _, _ := newTestClientWithHandler(t, fc.handler(t, id))
	now := time.Now().UTC()

	act := Action{ID: testActionOpID}
	badAct := Action{ID: "not-a-uuid"}
	badID := Identity{InstanceID: "not-a-vmid", Name: "bad"}

	if _, err := c.Start(ctx, badAct, id); err == nil {
		t.Fatal("expected Start bad action error")
	}
	if _, err := c.Start(ctx, act, badID); err == nil {
		t.Fatal("expected Start bad identity error")
	}
	goodIdle := IdleProof{
		InstanceID:    id.InstanceID,
		ReservationID: id.ReservationID,
		EvidenceID:    testEvidenceID,
		ObservedAt:    now,
		Drained:       true,
		NoActiveJob:   true,
	}
	if _, err := c.Stop(ctx, badAct, id, goodIdle); err == nil {
		t.Fatal("expected Stop bad action error")
	}
	if _, err := c.Stop(ctx, act, badID, goodIdle); err == nil {
		t.Fatal("expected Stop bad identity error")
	}
	staleIdle := goodIdle
	staleIdle.ObservedAt = now.Add(-2 * time.Hour)
	if _, err := c.Stop(ctx, act, id, staleIdle); err == nil {
		t.Fatal("expected Stop stale idle proof error")
	}
	goodDestroy := DestroyProof{
		IdleProof:            goodIdle,
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: testDigest,
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	if _, err := c.Destroy(ctx, badAct, id, goodDestroy); err == nil {
		t.Fatal("expected Destroy bad action error")
	}
	if _, err := c.Destroy(ctx, act, badID, goodDestroy); err == nil {
		t.Fatal("expected Destroy bad identity error")
	}
	badDestroy := goodDestroy
	badDestroy.StateReconciled = false
	if _, err := c.Destroy(ctx, act, id, badDestroy); err == nil {
		t.Fatal("expected Destroy state_reconciled=false error")
	}

	if _, err := c.Reconcile(ctx, "bad", id, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad opID error")
	}
	if _, err := c.Reconcile(ctx, act.ID, badID, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad identity error")
	}
	if _, err := c.Reconcile(ctx, act.ID, id, "unknown-kind", ""); err == nil {
		t.Fatal("expected Reconcile unknown kind error")
	}

	dir := t.TempDir()
	privFile := filepath.Join(dir, "secret.txt")
	if err := writePrivateBytes(privFile, []byte("secret-bytes")); err != nil {
		t.Fatalf("writePrivateBytes: %v", err)
	}
	if _, _, err := writeProxmoxTokenFile(ctx, filepath.Join(dir, "missing-wrapper"), dir, dir); err == nil {
		t.Fatal("expected writeProxmoxTokenFile missing wrapper error")
	}
	if port, err := reserveLoopbackPort(); err != nil || port <= 0 {
		t.Fatalf("reserveLoopbackPort = (%d, %v)", port, err)
	}

	rawMap := map[string]json.RawMessage{
		"str":  json.RawMessage(`"hello"`),
		"num":  json.RawMessage(`1`),
		"zero": json.RawMessage(`0`),
		"bt":   json.RawMessage(`true`),
		"bf":   json.RawMessage(`false`),
		"bad":  json.RawMessage(`{"nested":1}`),
	}
	if v, err := stringField(rawMap, "str"); err != nil || v != "hello" {
		t.Fatalf("stringField = (%q, %v)", v, err)
	}
	if _, err := stringField(rawMap, "missing"); err == nil {
		t.Fatal("expected missing stringField error")
	}
	if v, err := optionalStringField(rawMap, "missing"); err != nil || v != "" {
		t.Fatalf("optionalStringField missing = (%q, %v)", v, err)
	}
	if b, err := boolField(rawMap, "num"); err != nil || !b {
		t.Fatalf("boolField(1) = (%v, %v)", b, err)
	}
	if b, err := boolField(rawMap, "zero"); err != nil || b {
		t.Fatalf("boolField(0) = (%v, %v)", b, err)
	}
	if _, err := boolField(rawMap, "bad"); err == nil {
		t.Fatal("expected boolField bad JSON error")
	}
}

func TestProxmoxAdapterW35ConcurrencyRace(t *testing.T) {
	ctx := context.Background()
	id := testIdentity()
	fc := &fakeCluster{exists: true, status: "running", tplDigest: testDigest}
	c, _, _ := newTestClientWithHandler(t, fc.handler(t, id))

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				_, _ = c.List(ctx)
				_, _ = c.AvailableSlots(ctx)
				_, _ = c.OccupiedInstances(ctx)
				_, _ = c.GetTemplate(ctx, testTemplateID)
			}
		}()
	}
	wg.Wait()
}

func FuzzProxmoxFieldAndBridgeParsersW35(f *testing.F) {
	f.Add("virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19", "9020", `1`)
	f.Add("model=virtio,bridge=vmbr0,firewall=1", "0", `"1"`)
	f.Add("", "-5", `true`)
	f.Add("nobridge", "99999999999", `{"x":1}`)
	f.Fuzz(func(t *testing.T, netVal, vmidRaw, flagInput string) {
		_, _ = bridgeOf(netVal)
		_, _ = parseVMID(vmidRaw)
		_, _ = flagRaw(json.RawMessage(flagInput))
		m := map[string]json.RawMessage{"k": json.RawMessage(flagInput)}
		_, _ = stringField(m, "k")
		_, _ = optionalStringField(m, "k")
		_, _ = boolField(m, "k")
	})
}
