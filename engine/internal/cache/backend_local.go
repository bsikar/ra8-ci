// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LocalBackend stores objects on local disk with atomic rename staging.
type LocalBackend struct {
	rootDir string
}

// NewLocalBackend creates a filesystem-backed ObjectBackend under rootDir.
func NewLocalBackend(rootDir string) (*LocalBackend, error) {
	if strings.TrimSpace(rootDir) == "" || !filepath.IsAbs(rootDir) {
		return nil, fmt.Errorf("%w: local cache root must be an absolute path", ErrInvalid)
	}
	cleaned := filepath.Clean(rootDir)
	if err := os.MkdirAll(cleaned, 0o750); err != nil {
		return nil, fmt.Errorf("create local cache root %s: %w", cleaned, err)
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("stat local cache root %s: %w", cleaned, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: local cache root must be a non-symlink directory", ErrInvalid)
	}
	return &LocalBackend{rootDir: cleaned}, nil
}

func (b *LocalBackend) Name() string { return "local" }

func (b *LocalBackend) resolveKey(key string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(key, "/")))
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "..") || filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%w: invalid object key %q", ErrInvalid, key)
	}
	full := filepath.Join(b.rootDir, cleaned)
	rel, err := filepath.Rel(b.rootDir, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("%w: object key escapes cache root", ErrInvalid)
	}
	return full, nil
}

func (b *LocalBackend) Get(_ context.Context, key string) (io.ReadCloser, int64, error) {
	path, err := b.resolveKey(key)
	if err != nil {
		return nil, 0, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, ErrNotFound
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	return f, info.Size(), nil
}

func (b *LocalBackend) Head(_ context.Context, key string) (ObjectInfo, bool, error) {
	path, err := b.resolveKey(key)
	if err != nil {
		return ObjectInfo{}, false, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ObjectInfo{}, false, nil
		}
		return ObjectInfo{}, false, err
	}
	if !info.Mode().IsRegular() {
		return ObjectInfo{}, false, nil
	}
	return ObjectInfo{
		Key:        key,
		SizeBytes:  info.Size(),
		ModifiedAt: info.ModTime().UTC(),
	}, true, nil
}

func (b *LocalBackend) Put(_ context.Context, key string, r io.Reader, _ int64, _ string) error {
	path, err := b.resolveKey(key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := io.Copy(tmp, r); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (b *LocalBackend) Delete(_ context.Context, key string) error {
	path, err := b.resolveKey(key)
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (b *LocalBackend) Touch(_ context.Context, key string, at time.Time) error {
	path, err := b.resolveKey(key)
	if err != nil {
		return err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	err = os.Chtimes(path, at, at)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

func (b *LocalBackend) List(_ context.Context, prefix string) ([]ObjectInfo, error) {
	startDir := b.rootDir
	if strings.TrimSpace(prefix) != "" {
		candidate, err := b.resolveKey(strings.TrimSuffix(prefix, "/"))
		if err != nil {
			return nil, err
		}
		startDir = candidate
	}
	if _, err := os.Lstat(startDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var out []ObjectInfo
	err := filepath.WalkDir(startDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".tmp") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".tmp") || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(b.rootDir, path)
		if err != nil {
			return nil
		}
		key := filepath.ToSlash(rel)
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			return nil
		}
		out = append(out, ObjectInfo{
			Key:        key,
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC(),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
