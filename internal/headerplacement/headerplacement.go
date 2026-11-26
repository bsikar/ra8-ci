// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package headerplacement enforces module-private header placement: a header
// under a src/ directory shall be module-private and announce it with an
// _internal stem suffix. Ported from the Zig host tool
// tools/check_header_file_placement (RA8FW-335): the placement rules live
// here, the argv membrane and selftest in this file's Run.
package headerplacement

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Suffixes the predecessor's HEADER_SUFFIXES accepted, case-sensitively.
var headerSuffixes = []string{".h", ".hpp", ".hh", ".hxx"}

// Top-level directories the whole-tree sweep walks (SCAN_ROOTS).
var scanRoots = []string{"libs", "port", "examples", "tools", "apps", "tests"}

// Substrings that take a path out of scope wherever they appear
// (EXCLUDE_FRAGMENTS).
var excludeFragments = []string{
	"libs/third_party/",
	"apps/shared_libs/third_party/",
	"libs/ra8_fonts/",
}

// internalStemSuffix marks a src/ header as intentionally module-private.
const internalStemSuffix = "_internal"

// minPrivateHeaders: a whole-tree pass below this measured population has
// lost scope.
const minPrivateHeaders = 100

// buildTreeRoots: roots beneath which a per-target build tree legitimately
// appears, at any depth (lint_targets.BUILD_TREE_ROOTS).
var buildTreeRoots = map[string]bool{
	"docs": true, "examples": true, "local-poc": true, "port": true,
	"tests": true, "tools": true, "apps": true,
}

// toolOutputDirNames: directory names owned by a tool, matched at ANY depth
// (lint_targets.TOOL_OUTPUT_DIR_NAMES).
var toolOutputDirNames = map[string]bool{
	".zig-cache": true, "CMakeFiles": true, "_deps": true,
	"__pycache__": true, "node_modules": true,
}

func inList(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}

// isBuildDirName reports whether one path COMPONENT names a build tree:
// exact "build", or a "build-" / "build_" / "cmake-build-" prefix. The
// separator is required, so "builders" is NOT a build directory.
func isBuildDirName(name string) bool {
	if name == "build" {
		return true
	}
	return strings.HasPrefix(name, "build-") ||
		strings.HasPrefix(name, "build_") ||
		strings.HasPrefix(name, "cmake-build-")
}

// isBuildOutput reports whether repo-relative rel lives inside a build tree.
// DIRECTORY components only: a FILE called "build" is not a build tree,
// which is why the last component is never examined.
func isBuildOutput(rel string) bool {
	parts := strings.Split(rel, "/")
	if len(parts) < 2 {
		return false
	}
	first := parts[0]
	for i := 0; i < len(parts)-1; i++ {
		current := parts[i]
		if toolOutputDirNames[current] {
			return true
		}
		if isBuildDirName(current) && (i == 0 || buildTreeRoots[first]) {
			return true
		}
	}
	return false
}

// stripSlashes is Python's str.strip("/"), which strips BOTH ends.
func stripSlashes(text string) string {
	return strings.Trim(text, "/")
}

// isBuildOutputPath is lint_targets.is_build_output_path for a path that may
// be absolute. Backslashes fold to slashes, both ends lose their slashes,
// then a leading repo root or "./" is removed before the component-wise rule
// runs.
func isBuildOutputPath(path, repoRoot string) bool {
	folded := strings.ReplaceAll(path, "\\", "/")
	text := stripSlashes(folded)

	root := stripSlashes(strings.ReplaceAll(repoRoot, "\\", "/"))

	if root != "" && len(text) > len(root)+1 &&
		strings.HasPrefix(text, root) && text[len(root)] == '/' {
		text = text[len(root)+1:]
	} else if strings.HasPrefix(text, "./") {
		text = text[2:]
	}
	return isBuildOutput(text)
}

// pathName is the final path component, as pathlib.PurePath.name yields it.
func pathName(path string) string {
	trimmed := strings.TrimRight(path, "/")
	if cut := strings.LastIndexByte(trimmed, '/'); cut >= 0 {
		return trimmed[cut+1:]
	}
	return trimmed
}

// pathSuffix is pathlib.PurePath.suffix. A name that is all dots, or whose
// only dot is leading, has NO suffix: Path(".h").suffix is the empty string.
func pathSuffix(path string) string {
	name := pathName(path)
	if cut := strings.LastIndexByte(name, '.'); cut >= 0 {
		if cut == 0 {
			return ""
		}
		// A trailing dot is not a suffix either: Path("a.").suffix is "".
		if cut == len(name)-1 {
			return ""
		}
		return name[cut:]
	}
	return ""
}

// pathStem is pathlib.PurePath.stem: the name with pathSuffix removed.
func pathStem(path string) string {
	name := pathName(path)
	return name[:len(name)-len(pathSuffix(path))]
}

// isHeader reports whether the path's suffix is one the gate scans.
func isHeader(path string) bool {
	return inList(headerSuffixes, pathSuffix(path))
}

// matchesHeaderGlob reports whether a NAME matches one of the
// rglob("*<suffix>") patterns the predecessor discovered with. This is glob
// matching, NOT pathlib suffix semantics, and the two genuinely disagree:
// Path(".h").suffix is empty, so an explicitly listed file called ".h" was
// dropped by the predecessor's _is_header, while rglob("*.h") matches the
// same name and the directory walk never re-filtered its hits. Both halves
// are preserved here.
func matchesHeaderGlob(path string) bool {
	name := pathName(path)
	for _, suffix := range headerSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// isInternal reports whether the stem carries the _internal marker.
func isInternal(path string) bool {
	return strings.HasSuffix(pathStem(path), internalStemSuffix)
}

// governingDir returns the nearest inc/src ancestor component of the path's
// PARENT, or "" when none exists. The closest one to the file decides, so a
// module may nest an inc inside a src tree and the deeper inc wins.
func governingDir(path string) string {
	trimmed := strings.TrimRight(path, "/")
	cut := strings.LastIndexByte(trimmed, '/')
	if cut < 0 {
		return ""
	}
	parent := trimmed[:cut]
	index := len(parent)
	for index > 0 {
		slash := strings.LastIndexByte(parent[:index], '/')
		start := 0
		if slash >= 0 {
			start = slash + 1
		}
		part := parent[start:index]
		if part == "inc" {
			return "inc"
		}
		if part == "src" {
			return "src"
		}
		if slash < 0 {
			break
		}
		index = slash
	}
	return ""
}

// underSrc reports whether the header's nearest inc/src ancestor is a
// private src.
func underSrc(path string) bool {
	return governingDir(path) == "src"
}

// isExcluded reports whether any EXCLUDE_FRAGMENTS substring appears
// anywhere in the path, or the path is build output.
func isExcluded(path, repoRoot string) bool {
	if isBuildOutputPath(path, repoRoot) {
		return true
	}
	for _, fragment := range excludeFragments {
		if strings.Contains(path, fragment) {
			return true
		}
	}
	return false
}

// relativeTo is Path.relative_to(REPO_ROOT) when the path is under the root,
// else the path unchanged.
func relativeTo(path, repoRoot string) string {
	path, repoRoot = filepath.ToSlash(path), filepath.ToSlash(repoRoot)
	if repoRoot == "" {
		return path
	}
	root := strings.TrimRight(repoRoot, "/")
	if path == root {
		return "."
	}
	if len(path) > len(root)+1 && strings.HasPrefix(path, root) && path[len(root)] == '/' {
		return path[len(root)+1:]
	}
	return path
}

func joinPath(left, right string) string {
	left, right = filepath.ToSlash(left), filepath.ToSlash(right)
	if left == "" {
		return right
	}
	return strings.TrimRight(left, "/") + "/" + right
}

type auditResult struct {
	scanned   int
	offenders []string
}

// auditTargets counts the private headers and collects the misplaced ones.
// Targets that are not under a src/ directory are skipped before the count,
// so the scanned total is legitimately far smaller than the list handed in.
// Offenders sort in Python's sorted() order over str: unsigned code-point
// order, which over UTF-8 bytes is byte order.
func auditTargets(targets []string, repoRoot string) auditResult {
	scanned := 0
	var offenders []string
	for _, path := range targets {
		if !underSrc(path) {
			continue
		}
		scanned++
		if !isInternal(path) {
			offenders = append(offenders, relativeTo(path, repoRoot))
		}
	}
	sort.Slice(offenders, func(i, j int) bool { return offenders[i] < offenders[j] })
	return auditResult{scanned: scanned, offenders: offenders}
}

// censusOk reports whether the private-header census is non-vacuous for this
// mode. An explicit path list is exempt; a whole-tree sweep must clear the
// floor.
func censusOk(scanned int, explicitPaths bool) bool {
	return explicitPaths || scanned >= minPrivateHeaders
}

// directoryExcluded reports whether a DIRECTORY is out of scope, so the walk
// can stop at it. Every descendant of an excluded directory is excluded too:
// the build-output rule reads directory components only, and the vendored
// fragments are substrings of every path beneath them. The trailing
// component makes dirPath a directory component of the probe, the only
// position the build-output rule examines.
func directoryExcluded(dirPath, repoRoot string) bool {
	return isExcluded(dirPath+"/x", repoRoot)
}

// collectRecursive walks dirPath recursively and appends every entry whose
// NAME matches a header glob, DIRECTORIES INCLUDED. Path.rglob("*.h")
// matches a directory named "x.h", and the predecessor did not filter those
// out, so one under a src/ tree is scanned and can be reported. Excluded
// directories prune the walk.
func collectRecursive(dirPath, repoRoot string, out *[]string) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return
	}
	for _, entry := range entries {
		child := joinPath(dirPath, entry.Name())
		if matchesHeaderGlob(child) {
			*out = append(*out, child)
		}
		if entry.IsDir() {
			if directoryExcluded(child, repoRoot) {
				continue
			}
			collectRecursive(child, repoRoot, out)
		}
	}
}

// enumerateTargets reproduces _enumerate_targets. With an explicit list, a
// directory is expanded and a header-suffixed path is taken as given whether
// or not it exists; everything else is dropped. With no list, the scan roots
// are walked. Every hit passes the exclusion filter.
func enumerateTargets(repoRoot string, paths []string) []string {
	repoRoot = filepath.ToSlash(repoRoot)
	var out []string
	if len(paths) != 0 {
		for _, raw := range paths {
			resolved := filepath.ToSlash(raw)
			if !filepath.IsAbs(raw) && !strings.HasPrefix(resolved, "/") {
				resolved = joinPath(repoRoot, raw)
			}
			info, err := os.Stat(resolved)
			if err == nil && info.IsDir() {
				collectRecursive(resolved, repoRoot, &out)
			} else if isHeader(resolved) {
				out = append(out, resolved)
			}
		}
	} else {
		for _, root := range scanRoots {
			collectRecursive(joinPath(repoRoot, root), repoRoot, &out)
		}
	}

	var kept []string
	for _, path := range out {
		if !isExcluded(path, repoRoot) {
			kept = append(kept, path)
		}
	}
	return kept
}

// isLongOptionPrefixOf mirrors argparse's unambiguous-abbreviation rule.
// --selftest and --help are the only long options, so a "--s..." prefix is
// never ambiguous.
func isLongOptionPrefixOf(candidate, full string) bool {
	return len(candidate) >= 3 && strings.HasPrefix(full, candidate)
}

type parsedArgs struct {
	ok       bool
	help     bool
	selftest bool
	paths    []string
	bad      string
}

// parseArgs reproduces _parse_args: one store_true flag, a paths remainder,
// option abbreviation, and "--" ending option parsing. A bare "-" is a
// positional; anything else starting with a single dash is an unrecognized
// short option.
func parseArgs(argv []string) parsedArgs {
	var p parsedArgs
	optionsDone := false
	for _, argument := range argv {
		if optionsDone {
			p.paths = append(p.paths, argument)
			continue
		}
		if argument == "--" {
			optionsDone = true
			continue
		}
		if len(argument) >= 2 && strings.HasPrefix(argument, "--") {
			if isLongOptionPrefixOf(argument, "--selftest") {
				p.selftest = true
				continue
			}
			if isLongOptionPrefixOf(argument, "--help") {
				p.help = true
				return p
			}
			p.bad = argument
			return p
		}
		if len(argument) > 1 && argument[0] == '-' {
			if argument == "-h" {
				p.help = true
				return p
			}
			p.bad = argument
			return p
		}
		p.paths = append(p.paths, argument)
	}
	p.ok = true
	return p
}

const usageLine = "usage: check_header_file_placement.py [-h] [--selftest] [paths ...]\n"

// The argparse-rendered help, byte-for-byte, so a misspelled option still
// fails the way the Python did.
const helpText = usageLine + "\n" +
	"Gate: a header under a `src/` directory shall be module-private.\n" +
	"\n" +
	"positional arguments:\n" +
	"  paths\n" +
	"\n" +
	"options:\n" +
	"  -h, --help  show this help message and exit\n" +
	"  --selftest\n"

const guidance = "\nA header under a src/ directory is module-private and must say so.\n" +
	"For each offender, decide which it is and fix at the root:\n" +
	"  - public interface (consumed outside the module) -> move it to the\n" +
	"    module's inc/ directory;\n" +
	"  - genuinely module-private -> rename it '*_internal.h'.\n" +
	"Update every #include of the header in the same change.  There is no\n" +
	"waiver marker -- placement is the contract.\n"

// Run is the whole gate, minus the process shell: the argv membrane, the
// enumeration, the audit, the census and the renderers, over the repository
// root. The exit contract is the predecessor's: 0 every src/ header is
// *_internal (or an explicit path list filtered to nothing), 1 a misplaced
// header or a whole-tree sweep whose private-header census fell below the
// floor, 2 an argv error or --selftest handed paths.
func Run(ctx context.Context, root string, args []string, stdout, stderr io.Writer) int {
	if ctx == nil || root == "" || stdout == nil || stderr == nil {
		// The refusal cannot be announced down a writer the caller did not
		// supply: printing first is what turned a missing stderr into a
		// crash instead of the exit status this gate promises.
		if stderr != nil {
			fmt.Fprintln(stderr, "ra8ci header-file-placement: invalid input")
		}
		return 2
	}
	parsed := parseArgs(args)
	switch {
	case parsed.help:
		fmt.Fprint(stdout, helpText)
		return 0
	case parsed.bad != "":
		fmt.Fprint(stderr, usageLine)
		fmt.Fprintf(stderr, "check_header_file_placement.py: error: unrecognized arguments: %s\n", parsed.bad)
		return 2
	case parsed.selftest:
		if len(parsed.paths) != 0 {
			fmt.Fprint(stderr, "--selftest does not accept paths\n")
			return 2
		}
		return runSelftest(root, stdout, stderr)
	default:
		targets := enumerateTargets(root, parsed.paths)
		if len(targets) == 0 && len(parsed.paths) != 0 {
			fmt.Fprint(stderr, "check_header_file_placement.py: no headers to scan\n")
			return 0
		}
		result := auditTargets(targets, root)
		if !censusOk(result.scanned, len(parsed.paths) != 0) {
			fmt.Fprintf(stderr,
				"check_header_file_placement.py: whole-tree scan reached only %d private header(s), below floor %d\n",
				result.scanned, minPrivateHeaders)
			return 1
		}
		if len(result.offenders) == 0 {
			fmt.Fprintf(stdout,
				"check_header_file_placement.py: %d src/ header(s) scanned, all module-private (*_internal.h).\n",
				result.scanned)
			return 0
		}
		fmt.Fprintf(stderr,
			"check_header_file_placement.py: %d src/ header(s) are not *_internal.h:\n\n",
			len(result.offenders))
		for _, path := range result.offenders {
			fmt.Fprintf(stderr, "  %s\n", path)
		}
		fmt.Fprint(stderr, guidance)
		return 1
	}
}

// runSelftest builds the predecessor's temporary fixture tree, runs both
// directions over it, and reports every assertion that did not hold.
func runSelftest(repoRoot string, stdout, stderr io.Writer) int {
	var failures []string

	scratch, err := os.MkdirTemp("", "check-header-file-placement-selftest-")
	if err != nil {
		fmt.Fprintln(stderr, "ra8ci header-file-placement: selftest scratch failed:", err)
		return 1
	}
	defer os.RemoveAll(scratch)

	fixtures := []string{
		"tests/module/src/widget_internal.h",
		"tests/module/src/widget.h",
		"tests/module/src/sub/inc/public.h",
		"libs/third_party/vendor/src/public.h",
		"apps/shared_libs/third_party/vendor/src/public.h",
		"libs/ra8_fonts/src/generated.h",
		"CMakeFiles/src/generated.h",
	}
	absolute := make([]string, len(fixtures))
	for i, relative := range fixtures {
		full := joinPath(scratch, relative)
		absolute[i] = full
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			fmt.Fprintln(stderr, "ra8ci header-file-placement: selftest fixture failed:", err)
			return 1
		}
		if err := os.WriteFile(full, []byte("#pragma once\n"), 0o644); err != nil {
			fmt.Fprintln(stderr, "ra8ci header-file-placement: selftest fixture failed:", err)
			return 1
		}
	}
	good := absolute[0]
	bad := absolute[1]
	nestedPublic := absolute[2]

	// The fixture root is handed in as an absolute path, exactly as the
	// predecessor handed str(root) to _enumerate_targets, so exclusion and
	// relative rendering still run against the real repository root.
	targets := enumerateTargets(repoRoot, []string{scratch})
	mixed := auditTargets(targets, repoRoot)
	badRelative := relativeTo(bad, repoRoot)
	mixedOk := mixed.scanned == 2 && len(mixed.offenders) == 1 &&
		mixed.offenders[0] == badRelative
	if !mixedOk {
		failures = append(failures, fmt.Sprintf(
			"mixed fixture scanned=%d, offenders=%d; expected bad only",
			mixed.scanned, len(mixed.offenders)))
	}

	quietTargets := []string{good, nestedPublic}
	quiet := auditTargets(quietTargets, repoRoot)
	if quiet.scanned != 1 || len(quiet.offenders) != 0 {
		failures = append(failures,
			"private _internal.h or nearest nested inc/ did not stay quiet")
	}

	leaked := false
	for _, excluded := range absolute[3:] {
		for _, target := range targets {
			if target == excluded {
				leaked = true
			}
		}
	}
	if leaked {
		failures = append(failures,
			"vendor, generated-font, or build exclusion leaked into the scan")
	}

	if !isExcluded("tests/module/build/src/generated.h", repoRoot) {
		failures = append(failures, "tests/ build-tree output is not excluded")
	}

	hasTestsRoot := false
	for _, root := range scanRoots {
		if root == "tests" {
			hasTestsRoot = true
		}
	}
	if !hasTestsRoot {
		failures = append(failures,
			"tests/ is absent from the repository-wide scan roots")
	}

	if censusOk(minPrivateHeaders-1, false) {
		failures = append(failures,
			"collapsed whole-tree private-header census did not fail")
	}
	if !censusOk(0, true) {
		failures = append(failures,
			"explicit-file mode incorrectly requires the whole-tree floor")
	}

	if len(failures) != 0 {
		for _, failure := range failures {
			fmt.Fprintf(stderr, "  [FAIL] %s\n", failure)
		}
		return 1
	}
	fmt.Fprint(stdout,
		"check_header_file_placement.py --selftest: PASS (fire, quiet, tests, exclusions)\n")
	return 0
}
