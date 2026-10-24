package protocol

import (
	"strings"
	"testing"
)

// The artifact path bound is held at its value and refused one past it. Both
// paths are two segments that are each within the segment bound, so the total
// length is the only thing that changes.
func TestAnArtifactPathAtItsByteBoundIsAcceptedAndOnePastIsRefused(t *testing.T) {
	tail := strings.Repeat("b", maxArtifactSegmentBytes)
	atLimit := strings.Repeat("a", MaxArtifactPathBytes-len(tail)-1) + "/" + tail
	if len(atLimit) != MaxArtifactPathBytes || !ValidArtifactPath(atLimit) {
		t.Fatalf("artifact path of %d bytes refused", len(atLimit))
	}
	onePast := "a" + atLimit
	if len(onePast) != MaxArtifactPathBytes+1 || ValidArtifactPath(onePast) {
		t.Fatalf("artifact path of %d bytes accepted", len(onePast))
	}
}
