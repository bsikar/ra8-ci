// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package checkoutartifact

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestOpenSecurityBoundariesAndConcurrency(t *testing.T) {
	// Nil root must return ErrUnsafe rather than panicking.
	if _, err := Open(nil, "logs/out.txt"); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("nil root expected ErrUnsafe, got %v", err)
	}

	dir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	subDir := filepath.Join(dir, "logs", "uart")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir logs/uart: %v", err)
	}
	goodPath := filepath.Join(subDir, "capture.txt")
	if err := os.WriteFile(goodPath, []byte("ok-payload"), 0o644); err != nil {
		t.Fatalf("write capture.txt: %v", err)
	}
	rootFile := filepath.Join(dir, "summary.json")
	if err := os.WriteFile(rootFile, []byte(`{"ok":true}`), 0o644); err != nil {
		t.Fatalf("write summary.json: %v", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer root.Close()

	// Valid nested and root-level regular files open cleanly.
	f, err := Open(root, "logs/uart/capture.txt")
	if err != nil {
		t.Fatalf("Open valid nested failed: %v", err)
	}
	data, _ := io.ReadAll(f)
	_ = f.Close()
	if string(data) != "ok-payload" {
		t.Fatalf("unexpected payload %q", string(data))
	}

	f2, err := Open(root, "summary.json")
	if err != nil {
		t.Fatalf("Open root-level file failed: %v", err)
	}
	_ = f2.Close()

	// Invalid artifact paths refused with ErrUnsafe.
	for _, bad := range []string{"", "../escape.txt", "/abs.txt", "CON", "logs/NUL.txt", `a\b.txt`} {
		if _, err := Open(root, bad); !errors.Is(err, ErrUnsafe) {
			t.Errorf("Open(%q) expected ErrUnsafe, got %v", bad, err)
		}
	}

	// Directory as target -> ErrUnsafe.
	if _, err := Open(root, "logs/uart"); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("directory target expected ErrUnsafe, got %v", err)
	}
	// Missing file -> os.ErrNotExist.
	if _, err := Open(root, "logs/uart/missing.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file expected ErrNotExist, got %v", err)
	}
	// Missing parent -> os.ErrNotExist.
	if _, err := Open(root, "no_such_dir/file.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing parent expected ErrNotExist, got %v", err)
	}

	// Symlink file and symlink parent directory must both be refused with ErrUnsafe.
	symFile := filepath.Join(subDir, "link.txt")
	if err := os.Symlink(outsideFile, symFile); err == nil {
		if _, err := Open(root, "logs/uart/link.txt"); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("symlink file expected ErrUnsafe, got %v", err)
		}
	}
	symParent := filepath.Join(dir, "symdir")
	if err := os.Symlink(outsideDir, symParent); err == nil {
		if _, err := Open(root, "symdir/secret.txt"); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("symlink parent expected ErrUnsafe, got %v", err)
		}
	}

	// Concurrent Open calls under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fh, err := Open(root, "logs/uart/capture.txt")
			if err != nil {
				t.Errorf("concurrent Open failed: %v", err)
				return
			}
			got, _ := io.ReadAll(fh)
			_ = fh.Close()
			if string(got) != "ok-payload" {
				t.Errorf("unexpected concurrent payload %q", string(got))
			}
		}()
	}
	wg.Wait()
}

func FuzzOpenInvalidPaths(f *testing.F) {
	f.Add("logs/uart/capture.txt")
	f.Add("../escape.txt")
	f.Add("CON.txt")
	f.Add("")
	dir := f.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		f.Fatalf("OpenRoot: %v", err)
	}
	f.Cleanup(func() { _ = root.Close() })
	f.Fuzz(func(_ *testing.T, name string) {
		fh, err := Open(root, name)
		if err == nil {
			_ = fh.Close()
		}
	})
}
