// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import "testing"

func TestValidOutputPattern(t *testing.T) {
	valid := []string{
		"examples/ra8p1/build/ra8p1.elf",
		"examples/*/build/*.elf",
		"a?[b].elf",
		"build/out.bin",
	}
	invalid := []string{
		"",
		"/etc/passwd",
		"../escape.elf",
		"examples/../escape.elf",
		"a\\b.elf",
		"has space.elf",
		"nonprint\x01.elf",
		"colon:name.elf",
		"pipe|name.elf",
		"quote\"name.elf",
		"angle<name.elf",
		"angle>name.elf",
	}
	for _, pattern := range valid {
		if !ValidOutputPattern(pattern) {
			t.Fatalf("ValidOutputPattern(%q) = false, want true", pattern)
		}
	}
	for _, pattern := range invalid {
		if ValidOutputPattern(pattern) {
			t.Fatalf("ValidOutputPattern(%q) = true, want false", pattern)
		}
	}
	for _, pattern := range []string{"examples/*/build/*.elf", "a?[b].elf", "*.elf"} {
		if !IsOutputGlob(pattern) {
			t.Fatalf("IsOutputGlob(%q) = false, want true", pattern)
		}
	}
	for _, pattern := range []string{"examples/ra8p1/build/ra8p1.elf", "build/out.bin"} {
		if IsOutputGlob(pattern) {
			t.Fatalf("IsOutputGlob(%q) = true, want false", pattern)
		}
	}
}
