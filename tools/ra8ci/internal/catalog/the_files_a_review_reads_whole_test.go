package catalog

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The bounds on what a checkout review reads are held at their value and
// refused one past it. Both files are regular, so the size is the only thing
// that changes.
func TestReviewFilesAtTheirSizeBoundAreReadAndOnePastAreRefused(t *testing.T) {
	for _, bound := range []struct {
		name  string
		limit int64
	}{
		{"maxReadableManifestBytes", maxReadableManifestBytes},
		{"maxReadableDigestBytes", maxReadableDigestBytes},
	} {
		t.Run(bound.name, func(t *testing.T) {
			dir := t.TempDir()
			atLimit := filepath.Join(dir, "at-limit")
			if err := os.WriteFile(atLimit, bytes.Repeat([]byte("m"), int(bound.limit)), 0o600); err != nil {
				t.Fatal(err)
			}
			raw, err := readCheckoutFile(atLimit, bound.limit)
			if err != nil || int64(len(raw)) != bound.limit {
				t.Fatalf("file of %d bytes refused: %v", bound.limit, err)
			}
			onePast := filepath.Join(dir, "one-past")
			if err := os.WriteFile(onePast, bytes.Repeat([]byte("m"), int(bound.limit)+1), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readCheckoutFile(onePast, bound.limit); err == nil {
				t.Fatalf("file of %d bytes accepted", bound.limit+1)
			}
		})
	}
}
