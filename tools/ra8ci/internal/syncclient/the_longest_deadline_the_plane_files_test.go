package syncclient

import (
	"errors"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/spool"
)

// The filable-deadline bound is held at its value and refused one second past
// it. Tier and scope are filable values in both entries, so only the deadline
// changes.
func TestADeadlineAtItsBoundIsFiledAndOnePastIsRefused(t *testing.T) {
	entry := func(seconds int) spool.Entry {
		return spool.Entry{Tier: filableTiers[0], Scope: filableScopes[0], DeadlineSeconds: seconds}
	}
	if err := checkUploadedClassificationIsOneThePlaneFiles(entry(maxFilableDeadlineSeconds)); err != nil {
		t.Fatalf("deadline of %ds refused: %v", maxFilableDeadlineSeconds, err)
	}
	err := checkUploadedClassificationIsOneThePlaneFiles(entry(maxFilableDeadlineSeconds + 1))
	if !errors.Is(err, ErrUnfilableClassification) || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("deadline of %ds: %v", maxFilableDeadlineSeconds+1, err)
	}
}
