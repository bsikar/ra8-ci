// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package containerdriver

import (
	"bytes"
	"testing"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestLimitedBufferCapsCapturedMemory(t *testing.T) {
	lb := &limitedBuffer{max: 32}
	n, err := lb.Write(bytes.Repeat([]byte("A"), 100))
	if err != nil || n != 100 {
		t.Fatalf("Write returned (%d, %v), want (100, nil)", n, err)
	}
	if lb.buf.Len() != 32 {
		t.Fatalf("captured len = %d, want 32", lb.buf.Len())
	}
	n2, err := lb.Write([]byte("more"))
	if err != nil || n2 != 4 {
		t.Fatalf("second Write returned (%d, %v), want (4, nil)", n2, err)
	}
	if lb.buf.Len() != 32 {
		t.Fatalf("captured len grew to %d, want 32", lb.buf.Len())
	}
}

func TestControllerNilReceiverGuards(t *testing.T) {
	var nilCtrl *controller
	if _, err := nilCtrl.GetTemplate(nil, "img"); err == nil {
		t.Fatal("expected nil controller GetTemplate error")
	}
	if _, err := nilCtrl.OccupiedInstances(nil); err == nil {
		t.Fatal("expected nil controller OccupiedInstances error")
	}
	if _, err := nilCtrl.Get(nil, scaleset.Identity{}); err == nil {
		t.Fatal("expected nil controller Get error")
	}
	if _, err := nilCtrl.Clone(nil, scaleset.Action{}, scaleset.CloneSpec{}); err == nil {
		t.Fatal("expected nil controller Clone error")
	}
	if _, err := nilCtrl.Start(nil, scaleset.Action{}, scaleset.Identity{}); err == nil {
		t.Fatal("expected nil controller Start error")
	}
	if _, err := nilCtrl.Stop(nil, scaleset.Action{}, scaleset.Identity{}, scaleset.IdleProof{Drained: true, NoActiveJob: true}); err == nil {
		t.Fatal("expected nil controller Stop error")
	}
	if _, err := nilCtrl.Destroy(nil, scaleset.Action{}, scaleset.Identity{}, scaleset.DestroyProof{}); err == nil {
		t.Fatal("expected nil controller Destroy error")
	}
	if _, err := nilCtrl.Reconcile(nil, "op", scaleset.Identity{}, "running", ""); err == nil {
		t.Fatal("expected nil controller Reconcile error")
	}
}
