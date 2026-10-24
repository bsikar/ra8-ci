package provision

import (
	"bytes"
	"testing"
)

// The OpenTofu output bound is held at its value and refused one byte past it,
// whether the extra byte arrives in the same write or a later one.
func TestTerraformOutputAtItsByteBoundIsKeptAndOnePastIsRefused(t *testing.T) {
	full := &boundedTerraformBuffer{limit: maxTerraformOutputBytes}
	if n, err := full.Write(bytes.Repeat([]byte("o"), maxTerraformOutputBytes)); err != nil || n != maxTerraformOutputBytes {
		t.Fatalf("write of %d bytes: n=%d err=%v", maxTerraformOutputBytes, n, err)
	}
	if _, err := full.Write([]byte("o")); err == nil {
		t.Fatalf("byte %d accepted after a full buffer", maxTerraformOutputBytes+1)
	}
	oversized := &boundedTerraformBuffer{limit: maxTerraformOutputBytes}
	if _, err := oversized.Write(bytes.Repeat([]byte("o"), maxTerraformOutputBytes+1)); err == nil {
		t.Fatalf("single write of %d bytes accepted", maxTerraformOutputBytes+1)
	}
}
