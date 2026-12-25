// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package eildigest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestEILDigestRunErrorsMultiPatternAndRaceW25(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	// No args -> 2.
	var out bytes.Buffer
	if code := Run(ctx, root, nil, &out, &out); code != 2 || !strings.Contains(out.String(), "no patterns") {
		t.Fatalf("no args = (%d, %q)", code, out.String())
	}

	// Non-existent root -> 1.
	out.Reset()
	if code := Run(ctx, filepath.Join(root, "does-not-exist"), []string{"*.elf"}, &out, &out); code != 1 {
		t.Fatalf("missing root = (%d, %q)", code, out.String())
	}

	// Invalid output patterns (traversal / absolute) -> 2.
	for _, pat := range []string{"../escape.elf", "/etc/passwd.elf", "bad[glob.elf"} {
		out.Reset()
		if code := Run(ctx, root, []string{pat}, &out, &out); code != 2 {
			t.Fatalf("invalid pattern %q = (%d, %q), want 2", pat, code, out.String())
		}
	}

	// Create valid ELFs, non-ELF noise, a directory ending in .elf, and an escaping symlink.
	armDir := filepath.Join(root, "zig-out", "arm")
	if err := os.MkdirAll(armDir, 0o755); err != nil {
		t.Fatalf("mkdir armDir: %v", err)
	}
	elf1 := []byte("\x7fELFdemo-one")
	elf2 := []byte("\x7fELFdemo-two")
	if err := os.WriteFile(filepath.Join(armDir, "a.elf"), elf1, 0o600); err != nil {
		t.Fatalf("write a.elf: %v", err)
	}
	if err := os.WriteFile(filepath.Join(armDir, "b.elf"), elf2, 0o600); err != nil {
		t.Fatalf("write b.elf: %v", err)
	}
	if err := os.WriteFile(filepath.Join(armDir, "notes.bin"), []byte("not elf"), 0o600); err != nil {
		t.Fatalf("write notes.bin: %v", err)
	}
	if err := os.Mkdir(filepath.Join(armDir, "dir.elf"), 0o755); err != nil {
		t.Fatalf("mkdir dir.elf: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside.elf")
	_ = os.WriteFile(outside, []byte("\x7fELFoutside"), 0o600)
	_ = os.Symlink(outside, filepath.Join(armDir, "escape.elf"))

	// Pattern matching only non-ELF files -> 1.
	out.Reset()
	if code := Run(ctx, root, []string{"zig-out/arm/*.bin"}, &out, &out); code != 1 {
		t.Fatalf("non-elf pattern = (%d, %q), want 1", code, out.String())
	}

	// Pattern matching nothing -> 1.
	out.Reset()
	if code := Run(ctx, root, []string{"zig-out/arm/missing*.elf"}, &out, &out); code != 1 {
		t.Fatalf("unmatched pattern = (%d, %q), want 1", code, out.String())
	}

	// Directory named dir.elf fails digestFile -> 1.
	out.Reset()
	if code := Run(ctx, root, []string{"zig-out/arm/dir.elf"}, &out, &out); code != 1 {
		t.Fatalf("dir.elf = (%d, %q), want 1", code, out.String())
	}

	// Symlink escaping checkout fails digestFile -> 1.
	out.Reset()
	if code := Run(ctx, root, []string{"zig-out/arm/escape.elf"}, &out, &out); code != 1 {
		t.Fatalf("escape.elf = (%d, %q), want 1", code, out.String())
	}

	// Happy path: multi-pattern exact digest match.
	sum1 := sha256.Sum256(elf1)
	sum2 := sha256.Sum256(elf2)
	out.Reset()
	if code := Run(ctx, root, []string{"zig-out/arm/a.elf", "zig-out/arm/b.elf"}, &out, &out); code != 0 {
		t.Fatalf("valid multi-pattern = (%d, %q)", code, out.String())
	}
	got := out.String()
	if !strings.Contains(got, hex.EncodeToString(sum1[:])+"  zig-out/arm/a.elf") ||
		!strings.Contains(got, hex.EncodeToString(sum2[:])+"  zig-out/arm/b.elf") ||
		!strings.Contains(got, "2 elf file(s) digested") {
		t.Fatalf("unexpected digest output:\n%s", got)
	}

	// 8-goroutine -race stress on Run.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var buf bytes.Buffer
			if code := Run(ctx, root, []string{"zig-out/arm/a.elf", "zig-out/arm/b.elf"}, &buf, &buf); code != 0 {
				t.Errorf("worker %d Run = %d: %s", id, code, buf.String())
			}
		}(i)
	}
	wg.Wait()
}

func FuzzEILDigestPatternsW25(f *testing.F) {
	f.Add("zig-out/arm/*.elf")
	f.Add("../escape.elf")
	f.Add("zig-out/arm/a.elf")
	f.Add("[bad-glob")
	f.Add("")

	root := f.TempDir()
	armDir := filepath.Join(root, "zig-out", "arm")
	_ = os.MkdirAll(armDir, 0o755)
	_ = os.WriteFile(filepath.Join(armDir, "a.elf"), []byte("\x7fELFfuzz"), 0o600)
	_ = os.WriteFile(filepath.Join(armDir, "a.bin"), []byte("bin"), 0o600)

	f.Fuzz(func(t *testing.T, pattern string) {
		if len(pattern) > 256 || strings.ContainsRune(pattern, 0) {
			return
		}
		var out bytes.Buffer
		code := Run(context.Background(), root, []string{pattern}, &out, &out)
		if code != 0 && code != 1 && code != 2 {
			t.Fatalf("unexpected exit code %d for %q", code, pattern)
		}
	})
}
