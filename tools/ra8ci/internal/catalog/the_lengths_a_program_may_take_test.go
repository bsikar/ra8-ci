package catalog

import (
	"strings"
	"testing"
)

// Each bound on a dispatched program is held at its value and refused one past
// it. The inputs are otherwise valid, so the length is the only thing that
// changes between the two cases.

func TestAScriptPathAtItsByteBoundIsAcceptedAndOnePastIsRefused(t *testing.T) {
	stem := strings.Repeat("s", MaxScriptPathBytes-len(ScriptPathSuffix))
	atLimit := stem + ScriptPathSuffix
	if len(atLimit) != MaxScriptPathBytes || !ValidScriptPath(atLimit) {
		t.Fatalf("script path of %d bytes refused", len(atLimit))
	}
	onePast := "s" + atLimit
	if ValidScriptPath(onePast) {
		t.Fatalf("script path of %d bytes accepted", len(onePast))
	}
}

func TestAScriptPathAtItsDepthBoundIsAcceptedAndOnePastIsRefused(t *testing.T) {
	path := func(segments int) string {
		parts := make([]string, segments)
		for index := range parts {
			parts[index] = "d"
		}
		parts[segments-1] = "run" + ScriptPathSuffix
		return strings.Join(parts, "/")
	}
	if !ValidScriptPath(path(MaxScriptPathSegments)) {
		t.Fatalf("script path with %d segments refused", MaxScriptPathSegments)
	}
	if ValidScriptPath(path(MaxScriptPathSegments + 1)) {
		t.Fatalf("script path with %d segments accepted", MaxScriptPathSegments+1)
	}
}

func TestAProgramNameAtItsByteBoundPassesTheLengthRuleAndOnePastFailsIt(t *testing.T) {
	const lengthRule = "names no reviewed program"
	atLimit := Step{Name: "bounded", Program: strings.Repeat("p", MaxProgramBytes)}
	if err := ValidateStepDispatch(atLimit); err != nil && strings.Contains(err.Error(), lengthRule) {
		t.Fatalf("program of %d bytes failed the length rule: %v", MaxProgramBytes, err)
	}
	onePast := Step{Name: "bounded", Program: strings.Repeat("p", MaxProgramBytes+1)}
	if err := ValidateStepDispatch(onePast); err == nil || !strings.Contains(err.Error(), lengthRule) {
		t.Fatalf("program of %d bytes passed the length rule: %v", MaxProgramBytes+1, err)
	}
}

func TestAToolNameAtItsByteBoundPassesTheLengthRuleAndOnePastFailsIt(t *testing.T) {
	const lengthRule = "names an invalid ra8ci tool"
	atLimit := Step{Name: "bounded", Program: ToolProgramPrefix + strings.Repeat("t", MaxToolNameBytes)}
	if err := ValidateStepDispatch(atLimit); err != nil && strings.Contains(err.Error(), lengthRule) {
		t.Fatalf("tool name of %d bytes failed the length rule: %v", MaxToolNameBytes, err)
	}
	onePast := Step{Name: "bounded", Program: ToolProgramPrefix + strings.Repeat("t", MaxToolNameBytes+1)}
	if err := ValidateStepDispatch(onePast); err == nil || !strings.Contains(err.Error(), lengthRule) {
		t.Fatalf("tool name of %d bytes passed the length rule: %v", MaxToolNameBytes+1, err)
	}
}
