package neutral

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The keyring size bound is held at its value and refused one past it. Both
// files are regular, mode 0644 and the same JSON padded with spaces, so the
// size is the only thing that changes. Linux only: the loader's group/other
// permission rule cannot be expressed through Windows file modes.
func TestAKeyringAtItsByteBoundPassesTheSizeRuleAndOnePastFailsIt(t *testing.T) {
	const sizeRule = "must be a bounded regular file"
	const document = `{"schema_version":1,"agents":[]}`
	write := func(name string, size int) string {
		path := filepath.Join(t.TempDir(), name)
		body := document + strings.Repeat(" ", size-len(document))
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if _, err := LoadVerifierFile(write("at-limit.json", maxVerifierKeyringBytes)); err == nil ||
		strings.Contains(err.Error(), sizeRule) {
		t.Fatalf("keyring of %d bytes: %v", maxVerifierKeyringBytes, err)
	}
	_, err := LoadVerifierFile(write("one-past.json", maxVerifierKeyringBytes+1))
	if err == nil || !strings.Contains(err.Error(), sizeRule) {
		t.Fatalf("keyring of %d bytes passed the size rule: %v", maxVerifierKeyringBytes+1, err)
	}
}
