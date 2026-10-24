package demand

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The label bound is held at its value and refused one past it. Every label is
// distinct and valid, so the count is the only thing that changes.
func TestAJobAskingForMaxLabelsIsAcceptedAndOneMoreIsRefused(t *testing.T) {
	labels := func(count int) []string {
		out := make([]string, count)
		for index := range out {
			out[index] = fmt.Sprintf("label-%d", index)
		}
		return out
	}
	atLimit := sampleEvent("github-app")
	atLimit.Labels = labels(MaxLabels)
	if err := atLimit.Validate(); err != nil {
		t.Fatalf("event with %d labels refused: %v", MaxLabels, err)
	}
	onePast := sampleEvent("github-app")
	onePast.Labels = labels(MaxLabels + 1)
	err := onePast.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "labels") {
		t.Fatalf("event with %d labels: %v", MaxLabels+1, err)
	}
}
