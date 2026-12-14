package eildigest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

func TestRunDigestsNestedELF(t *testing.T) {
	root := t.TempDir()
	subdir := filepath.Join(root, "examples", "test", "build")
	if err := os.MkdirAll(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("firmware fixture")
	if err := os.WriteFile(filepath.Join(subdir, "test.elf"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	code := Run(context.Background(), root, []string{"examples/*/build/*.elf"}, &out, io.Discard)
	want := fmt.Sprintf("%x  examples/test/build/test.elf\n", sha256.Sum256(data))
	if code != 0 || !strings.Contains(out.String(), want) {
		t.Fatalf("exit %d, output %s", code, out.String())
	}
}

func TestRunRefusesSymlinkedELF(t *testing.T) {
	root, elsewhere := t.TempDir(), t.TempDir()
	data := []byte("unrelated test fixture")
	outside := filepath.Join(elsewhere, "test.elf")
	if err := os.WriteFile(outside, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "test.elf")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symbolic link unavailable: %v", err)
		}
		t.Fatal(err)
	}
	var out strings.Builder
	code := Run(context.Background(), root, []string{"*.elf"}, &out, io.Discard)
	if code == 0 || strings.Contains(out.String(), fmt.Sprintf("%x", sha256.Sum256(data))) {
		t.Fatalf("out-of-checkout fixture was accepted: exit %d, output %s", code, out.String())
	}
}

func TestRunRefusesOversizeELF(t *testing.T) {
	root := t.TempDir()
	image, err := os.Create(filepath.Join(root, "oversize.elf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := image.Truncate(protocol.MaxArtifactBytes + 1); err != nil {
		_ = image.Close()
		t.Fatal(err)
	}
	if err := image.Close(); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	code := Run(context.Background(), root, []string{"*.elf"}, &out, io.Discard)
	if code == 0 || !strings.Contains(out.String(), "exceeds artifact size limit") {
		t.Fatalf("oversize fixture was accepted: exit %d, output %s", code, out.String())
	}
}

func TestRunDigestsZigOutARM(t *testing.T) {
	root := t.TempDir()
	armDir := filepath.Join(root, "zig-out", "arm")
	if err := os.MkdirAll(armDir, 0o700); err != nil {
		t.Fatal(err)
	}
	blinkData := []byte("blink zig-out fixture")
	if err := os.WriteFile(filepath.Join(armDir, "blink.elf"), blinkData, 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	code := Run(context.Background(), root, []string{"zig-out/arm/*.elf"}, &out, io.Discard)
	want := fmt.Sprintf("%x  zig-out/arm/blink.elf\n", sha256.Sum256(blinkData))
	if code != 0 || !strings.Contains(out.String(), want) {
		t.Fatalf("exit %d, output %s", code, out.String())
	}
	out.Reset()
	code = Run(context.Background(), root, []string{"zig-out/arm/blink.elf"}, &out, io.Discard)
	if code != 0 || !strings.Contains(out.String(), want) {
		t.Fatalf("exact path exit %d, output %s", code, out.String())
	}
}
