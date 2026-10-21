// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package newlinegate

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/bsikar/ra8-firmware/tools/ra8ci/internal/testfirmwaretree"
)

// This gate's self-test derives its scope from the firmware tree it guards, so
// it can go red because the TREE moved rather than because the gate did. CI
// runs it that way, so the tests do too. The gate ships in ra8ci, not in that
// tree, so the tree comes from RA8CI_FIRMWARE_ROOT.
func treeTheGateShipsIn(t *testing.T) string {
	t.Helper()
	return testfirmwaretree.Root(t)
}

func TestTheSelfTestHoldsOverTheTreeItShipsIn(t *testing.T) {
	var out, errs bytes.Buffer
	if code := Run(context.Background(), treeTheGateShipsIn(t), []string{"--selftest"}, &out, &errs); code != 0 {
		t.Fatalf("code = %d, want 0; stderr %q", code, errs.String())
	}
	if !strings.Contains(out.String(), "selftest passed") {
		t.Errorf("stdout = %q, want the passing line", out.String())
	}
	// A self-test that held has nothing to report.
	if errs.String() != "" {
		t.Errorf("stderr = %q, want nothing from a self-test that held", errs.String())
	}
}
