package protocol

import (
	"strings"
	"testing"
)

// The artifact depth bound is held at its value and refused one past it. Every
// segment is one valid byte, so the depth is the only thing that changes.
func TestAnArtifactPathAtItsDepthBoundIsAcceptedAndOnePastIsRefused(t *testing.T) {
	path := func(segments int) string {
		return strings.TrimSuffix(strings.Repeat("a/", segments), "/")
	}
	if !ValidArtifactPath(path(maxArtifactDepth)) {
		t.Fatalf("artifact path with %d segments refused", maxArtifactDepth)
	}
	if ValidArtifactPath(path(maxArtifactDepth + 1)) {
		t.Fatalf("artifact path with %d segments accepted", maxArtifactDepth+1)
	}
}
