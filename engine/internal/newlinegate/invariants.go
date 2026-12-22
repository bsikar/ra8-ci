// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package newlinegate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// unreadable names a path the gate was asked to judge and could not open.
//
// Run's exit codes already state the rule this serves: 0 is clean, 1 is
// findings, and 2 means the scan could not be trusted. The derived sweep is
// held to that twice, by trackedFloor on what git listed and fileFloor on what
// survived the filters, both there because a sweep that collapses to nothing
// otherwise prints a clean line over a tree it never opened.
//
// The explicit path had no such guard, in two places. A named path that could
// not be stat'd was kept as a target whenever its suffix looked like source,
// and the scan loop answered every read error with continue. So a path typed
// wrong, a file renamed since the caller built its list, or a dangling symlink
// inside a named directory came back as "1 file(s) scanned, all end in a
// newline." That is the failure the floors exist to prevent, arriving one file
// at a time and reported as a pass, which is worse than the collapsed sweep
// because the caller asked about that exact file and was told it was fine.
//
// A path that opens and is simply not first-party source, a .md or a .json, is
// still skipped in silence: a caller hands over a list and expects the gate to
// pick its own files out of it. What is refused is only a path the gate cannot
// read at all, and the refusal names it and says why.
func unreadable(root, path string, err error) error {
	return fmt.Errorf("cannot read %s: %w", displayPath(root, path), err)
}

// scriptFloor is the number of extensionless scripts the selftest expects to
// find in the derived scope. The checkout holds five, all under scripts/git;
// the floor sits below that so a hook being renamed does not fail the gate,
// while a scope that loses the whole set does.
const scriptFloor = 3

// isScriptWithoutSuffix reports whether an extensionless file is a shell or
// python script, read from its own first line.
//
// isSource judges a suffix, plus three names spelled out (CMakeLists.txt,
// justfile, Justfile). Every first-party script that carries no suffix at all
// was therefore in neither scope of this gate: scripts/git/commit-msg,
// hook-launcher, post-checkout, post-commit and post-merge are shell scripts
// the repository installs as git hooks, and the final-newline rule applies to
// them exactly as it does to a .sh. They were not being scanned, by --all or
// by a named directory.
//
// The sibling gate settled the same question the other way round in
// asciigate.inWalkScope: its derived scope already read these files and only
// its walk was blind to them, and the reason given there holds here too, that
// one rule with two scopes that disagree is the whole problem. This gate was
// blind in both.
//
// The shebang is read from the file, so an extensionless file that is not a
// script (a LICENSE, a fixture, a binary without a suffix) stays out of scope.
func isScriptWithoutSuffix(path string) bool {
	if filepath.Ext(path) != "" {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	var head [200]byte
	read, _ := file.Read(head[:])
	line := string(head[:read])
	if !strings.HasPrefix(line, "#!") {
		return false
	}
	line = strings.ReplaceAll(line[2:], "/usr/bin/env", " ")
	line = strings.ReplaceAll(line, "/", " ")
	for _, word := range strings.Fields(line) {
		switch strings.SplitN(word, "-", 2)[0] {
		case "sh", "bash", "zsh", "dash", "python", "python3":
			return true
		}
	}
	return false
}
