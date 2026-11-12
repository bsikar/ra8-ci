// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package waverefs

import (
	"strings"
	"testing"
)

func TestMaxFindingsShownAtLimitAndOnePast(t *testing.T) {
	atLimit := make(map[string]string, maxFindingsShown)
	for i := 0; i < maxFindingsShown; i++ {
		atLimit["docs/c"+itoa(i)+".md"] = "see Wave 1 for this\n"
	}
	code, out, errs := ran(t, plantFullScope(t, atLimit))
	if code != 1 || strings.Contains(out, "(truncated)") || strings.Count(out, "see Wave 1 for this") != maxFindingsShown {
		t.Fatalf("at %d findings: code=%d errs=%q out=%q", maxFindingsShown, code, errs, out)
	}

	const overCount = maxFindingsShown + 1
	onePast := make(map[string]string, overCount)
	for i := 0; i < overCount; i++ {
		onePast["docs/c"+itoa(i)+".md"] = "see Wave 2 for this\n"
	}
	code, out, errs = ran(t, plantFullScope(t, onePast))
	if code != 1 || !strings.Contains(out, "... 1 more (truncated)") || strings.Count(out, "see Wave 2 for this") != maxFindingsShown {
		t.Fatalf("at %d findings: code=%d errs=%q out=%q", overCount, code, errs, out)
	}
}
