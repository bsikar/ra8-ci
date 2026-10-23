// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilspec

import (
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/bsikar/ra8ci/internal/testfirmwaretree"
)

// Every hil.conf in the firmware tree must parse with the typed schema. A
// field the firmware starts using without a typed disposition here is
// refused by Load, and this test names the manifest and the reason, so the
// gap shows up the day it appears rather than on the bench.
func TestEveryFirmwareManifestParsesWithTheTypedSchema(t *testing.T) {
	root := testfirmwaretree.Root(t)
	var manifests []string
	walkErr := filepath.WalkDir(filepath.Join(root, "examples"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && entry.Name() == "hil.conf" {
			relative, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			manifests = append(manifests, filepath.ToSlash(relative))
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk the firmware examples: %v", walkErr)
	}
	if len(manifests) == 0 {
		t.Fatal("found no hil.conf under examples/: the walk is broken, not the manifests clean")
	}
	for _, manifest := range manifests {
		if _, err := Load(root, manifest); err != nil {
			t.Errorf("%s is refused by the typed HIL schema: %v", manifest, err)
		}
	}
}
