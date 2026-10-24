package provision

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Each credential-file bound is held at its value and refused one past it. The
// files are regular and non-empty either way, so the size is the only thing
// that changes. The private-file check is off here: it is a separate rule with
// its own tests, and it behaves differently per OS.
func TestCredentialFilesAtTheirSizeBoundAreReadAndOnePastAreRefused(t *testing.T) {
	for _, bound := range []struct {
		name  string
		limit int64
	}{
		{"maxClientKeyBytes", maxClientKeyBytes},
		{"maxServerCABundleBytes", maxServerCABundleBytes},
	} {
		t.Run(bound.name, func(t *testing.T) {
			dir := t.TempDir()
			atLimit := filepath.Join(dir, "at-limit")
			if err := os.WriteFile(atLimit, bytes.Repeat([]byte("k"), int(bound.limit)), 0o600); err != nil {
				t.Fatal(err)
			}
			content, err := readRegularFile(atLimit, bound.limit, false)
			if err != nil || int64(len(content)) != bound.limit {
				t.Fatalf("file of %d bytes refused: %v", bound.limit, err)
			}
			onePast := filepath.Join(dir, "one-past")
			if err := os.WriteFile(onePast, bytes.Repeat([]byte("k"), int(bound.limit)+1), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readRegularFile(onePast, bound.limit, false); err == nil {
				t.Fatalf("file of %d bytes accepted", bound.limit+1)
			}
		})
	}
}
