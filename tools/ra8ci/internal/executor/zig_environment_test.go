// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package executor

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/catalog"
)

func TestCleanEnvironmentValidatesZigCacheDirectories(t *testing.T) {
	root := aCheckout(t)
	outside := aCheckout(t)
	globalCache := filepath.Join(outside, "zig-global")
	localCache := filepath.Join(outside, "zig-local")

	t.Run("external absolute cache directories are preserved", func(t *testing.T) {
		t.Setenv("ZIG_GLOBAL_CACHE_DIR", globalCache)
		t.Setenv("ZIG_LOCAL_CACHE_DIR", localCache)
		env, err := cleanEnvironment(root)
		if err != nil {
			t.Fatalf("external zig cache directories refused: %v", err)
		}
		joined := "\n" + strings.Join(env, "\n") + "\n"
		if !strings.Contains(joined, "\nZIG_GLOBAL_CACHE_DIR="+globalCache+"\n") ||
			!strings.Contains(joined, "\nZIG_LOCAL_CACHE_DIR="+localCache+"\n") {
			t.Fatalf("zig cache directories missing from clean environment: %q", joined)
		}
	})

	for _, key := range []string{"ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR"} {
		t.Run(key+" relative is refused", func(t *testing.T) {
			t.Setenv(key, filepath.Join("relative", "zig-cache"))
			_, err := cleanEnvironment(root)
			if !errors.Is(err, ErrUnsafeEnvironment) || !strings.Contains(err.Error(), key) {
				t.Fatalf("%s relative: want ErrUnsafeEnvironment naming key, got %v", key, err)
			}
		})
		t.Run(key+" inside checkout is refused", func(t *testing.T) {
			t.Setenv(key, filepath.Join(root, ".zig-cache"))
			_, err := cleanEnvironment(root)
			if !errors.Is(err, ErrUnsafeEnvironment) || !strings.Contains(err.Error(), key) {
				t.Fatalf("%s inside checkout: want ErrUnsafeEnvironment naming key, got %v", key, err)
			}
		})
	}
}

func TestBoundStepAppendsTypedZigDefinesWithoutDisplacingBuildStep(t *testing.T) {
	task := catalog.Task{
		Name: "zig-arm",
		ArgsSchema: catalog.ArgsSchema{
			Defines: []catalog.DefineOption{
				{Name: "build-type", Type: catalog.DefineTypeEnum, Values: []string{"Debug", "Release", "RelWithDebInfo"}},
				{Name: "off-target", Type: catalog.DefineTypeBool},
			},
		},
		Steps: []catalog.Step{{
			Name:    "arm",
			Program: catalog.DispatchZig,
			Args:    []string{"build", "arm"},
		}},
	}
	bound, err := task.BindArguments(map[string]string{
		"build-type": "Release",
		"off-target": "true",
	})
	if err != nil {
		t.Fatalf("BindArguments: %v", err)
	}
	dispatch, err := boundStep(task.Steps[0], bound)
	if err != nil {
		t.Fatalf("boundStep: %v", err)
	}
	want := []string{"build", "arm", "-Dbuild-type=Release", "-Doff-target=true"}
	if strings.Join(dispatch.Args, "\x1f") != strings.Join(want, "\x1f") {
		t.Fatalf("dispatch.Args = %q, want %q", dispatch.Args, want)
	}
	if len(task.Steps[0].Args) != 2 {
		t.Fatalf("reviewed step mutated: %q", task.Steps[0].Args)
	}
}
