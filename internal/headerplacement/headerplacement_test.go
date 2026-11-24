// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package headerplacement

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestPathSuffixQuirks(t *testing.T) {
	cases := []struct{ path, want string }{
		{"a.h", ".h"},
		{"a.hpp", ".hpp"},
		{".h", ""},
		{"a.", ""},
		{"a.b.h", ".h"},
		{"noext", ""},
	}
	for _, c := range cases {
		if got := pathSuffix(c.path); got != c.want {
			t.Errorf("pathSuffix(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}

func TestHeaderNameVersusGlob(t *testing.T) {
	// pathlib suffix semantics and rglob glob semantics disagree on ".h":
	// an explicitly listed ".h" was dropped, the walk matched it.
	if isHeader(".h") {
		t.Error("isHeader(.h) should be false (pathlib has no suffix there)")
	}
	if !matchesHeaderGlob("src/.h") {
		t.Error("matchesHeaderGlob(src/.h) should be true (glob *.h matches)")
	}
	if isHeader("a.H") {
		t.Error("suffix matching is case-sensitive")
	}
}

func TestIsInternal(t *testing.T) {
	if !isInternal("src/widget_internal.h") {
		t.Error("internal stem not recognized")
	}
	if isInternal("src/internal.h") {
		t.Error("bare 'internal' is not the _internal marker")
	}
}

func TestIsBuildOutput(t *testing.T) {
	cases := []struct {
		rel  string
		want bool
	}{
		{"build/src/x.h", true},
		{"build", false},
		{"build/sub", true},
		{"build-x.h", false},
		{"builders/src/x.h", false},
		{"cmake-build-debug/lib.h", true},
		{"tests/module/build/src/generated.h", true},
		{"docs/build/paper.h", true},
		{"port/board/cmake-build-rel/x.h", true},
		{"tools/x/.zig-cache/src/x.h", true},
		{"src/node_modules/x.h", true},
		{"apps/myapp/_deps/spdlog-build/lib/x.h", true},
		{"libs/nothing/to/see.h", false},
	}
	for _, c := range cases {
		if got := isBuildOutput(c.rel); got != c.want {
			t.Errorf("isBuildOutput(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
}

func TestIsBuildOutputPathStripsRootAndDots(t *testing.T) {
	root := "/repo"
	if !isBuildOutputPath("/repo/tests/build/x.h", root) {
		t.Error("absolute repo path under build tree should be build output")
	}
	if !isBuildOutputPath("./tests/build/x.h", root) {
		t.Error("./-prefixed path under build tree should be build output")
	}
	if !isBuildOutputPath(`C:\repo\tests\build\x.h`, `C:\repo`) {
		t.Error("backslash path should fold and strip")
	}
	if isBuildOutputPath("/repo/tests/module/src/x.h", root) {
		t.Error("ordinary tests path should not be build output")
	}
	if !isBuildOutputPath("tests/build/x.h", "/repo") {
		t.Error("a path outside the root passes through and can still match")
	}
}

func TestGoverningDirNearest(t *testing.T) {
	cases := []struct {
		path, want string
	}{
		{"src/a/x.h", "src"},
		{"libs/m/src/a/inc/x.h", "inc"},
		{"libs/m/inc/a/src/x.h", "src"},
		{"libs/m/a/x.h", ""},
		{"src/", ""},
		{"src", ""},
	}
	for _, c := range cases {
		if got := governingDir(c.path); got != c.want {
			t.Errorf("governingDir(%q) = %q, want %q", c.path, got, c.want)
		}
	}
	if !underSrc("src/a/x.h") || underSrc("src/a/inc/x.h") {
		t.Error("underSrc follows the nearest inc/src ancestor")
	}
}

func TestExcludeFragmentsAnywhere(t *testing.T) {
	if !isExcluded("/repo/libs/third_party/vendor/src/x.h", "/repo") {
		t.Error("vendored code is out of scope")
	}
	if !isExcluded("/repo/apps/shared_libs/third_party/x.h", "/repo") {
		t.Error("shared-libs vendored code is out of scope")
	}
	if !isExcluded("/repo/libs/ra8_fonts/src/x.h", "/repo") {
		t.Error("generated fonts are out of scope")
	}
	if isExcluded("/repo/libs/m/src/x.h", "/repo") {
		t.Error("ordinary module path must stay in scope")
	}
}

func TestRelativeAndJoin(t *testing.T) {
	if got := relativeTo("/repo/libs/x.h", "/repo"); got != "libs/x.h" {
		t.Errorf("relativeTo under root = %q", got)
	}
	if got := relativeTo("/elsewhere/x.h", "/repo"); got != "/elsewhere/x.h" {
		t.Errorf("relativeTo outside root = %q", got)
	}
	if joinPath("", "b") != "b" || joinPath("a/", "b") != "a/b" {
		t.Error("joinPath trims the left side only")
	}
}

func TestParseArgs(t *testing.T) {
	p := parseArgs([]string{"--self", "dir", "--", "-x", "f"})
	if !p.selftest || len(p.paths) != 3 || p.paths[1] != "-x" {
		t.Errorf("abbreviation and -- handling: %+v", p)
	}
	if p := parseArgs([]string{"--nope"}); p.bad == "" || p.selftest {
		t.Errorf("unrecognized long option should abort: %+v", p)
	}
	if p := parseArgs([]string{"-h"}); !p.help {
		t.Errorf("-h is help")
	}
	if p := parseArgs([]string{"-x"}); p.bad == "" {
		t.Errorf("unrecognized short option should abort")
	}
	if p := parseArgs([]string{"-"}); p.bad != "" || len(p.paths) != 1 {
		t.Errorf("bare - is positional")
	}
}

func TestRunExitContract(t *testing.T) {
	root := t.TempDir()
	var out, errb bytes.Buffer

	if got := Run(context.Background(), root, []string{"--help"}, &out, &errb); got != 0 {
		t.Errorf("--help should exit 0, got %d", got)
	}
	if !strings.Contains(out.String(), "usage:") {
		t.Error("help should print the usage line")
	}

	out.Reset()
	errb.Reset()
	if got := Run(context.Background(), root, []string{"--definitely-not"}, &out, &errb); got != 2 {
		t.Errorf("unrecognized option should exit 2, got %d", got)
	}
	if !strings.Contains(errb.String(), "unrecognized arguments: --definitely-not") {
		t.Errorf("argparse-style error line missing: %q", errb.String())
	}

	out.Reset()
	errb.Reset()
	if got := Run(context.Background(), root, []string{"--selftest", "x"}, &out, &errb); got != 2 {
		t.Errorf("--selftest with paths should exit 2, got %d", got)
	}
	if !strings.Contains(errb.String(), "--selftest does not accept paths") {
		t.Errorf("selftest refusal text missing: %q", errb.String())
	}

	if got := Run(context.Background(), root, []string{"--selftest"}, &out, &errb); got != 0 {
		t.Errorf("selftest should pass, got %d; stderr %q", got, errb.String())
	}
	if !strings.Contains(out.String(), "PASS") {
		t.Error("selftest should print PASS")
	}
}

func TestRunCleanAndCensus(t *testing.T) {
	root := t.TempDir()
	var out, errb bytes.Buffer

	// Empty whole-tree sweep: census collapse, exit 1.
	if got := Run(context.Background(), root, nil, &out, &errb); got != 1 {
		t.Errorf("collapsed census should exit 1, got %d", got)
	}
	if !strings.Contains(errb.String(), "below floor 100") {
		t.Errorf("census collapse text missing: %q", errb.String())
	}

	// Explicit list filtered to nothing: exit 0 with the quiet message.
	out.Reset()
	errb.Reset()
	if got := Run(context.Background(), root, []string{"does/not/exist.txt"}, &out, &errb); got != 0 {
		t.Errorf("explicit path list filtered to nothing should exit 0, got %d", got)
	}
	if !strings.Contains(errb.String(), "no headers to scan") {
		t.Errorf("no-headers message missing: %q", errb.String())
	}

	// An explicit _internal header stays clean.
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "widget_internal.h"), []byte("#pragma once\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if got := Run(context.Background(), root, []string{"src/widget_internal.h"}, &out, &errb); got != 0 {
		t.Errorf("explicit _internal header should exit 0, got %d; stderr %q", got, errb.String())
	}
}

func TestRunMisplacedHeader(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "libs", "m", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "libs", "m", "src", "widget.h"), []byte("#pragma once\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if got := Run(context.Background(), root, []string{"libs/m/src/widget.h"}, &out, &errb); got != 1 {
		t.Errorf("misplaced header should exit 1, got %d", got)
	}
	if !strings.Contains(errb.String(), "libs/m/src/widget.h") || !strings.Contains(errb.String(), "*_internal.h") {
		t.Errorf("offender report missing the path and guidance: %q", errb.String())
	}
}

func TestWalkIncludesHeaderNamedDirectoryAndPrunesBuild(t *testing.T) {
	root := t.TempDir()
	paths := []string{
		filepath.Join(root, "src", "a.h"),
		filepath.Join(root, "src", "x.h"),
		filepath.Join(root, "src", "sub", "b.h"),
		filepath.Join(root, "tests", "build", "generated.h"),
	}
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#pragma once\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := enumerateTargets(root, []string{root})
	if len(got) != 3 {
		t.Fatalf("expected 3 targets (build pruned), got %d: %v", len(got), got)
	}
}

// The remaining behavioural pins from the Zig suite
// (tools/check_header_file_placement/tests/internal_test.zig), mirrored so
// the Go port and the Zig tool agree case for case.

func TestSuffixAndStemQuirks(t *testing.T) {
	if got := pathSuffix(".h.h"); got != ".h" {
		t.Errorf("pathSuffix(.h.h) = %q, want .h", got)
	}
	if got := pathStem(".h.h"); got != ".h" {
		t.Errorf("pathStem(.h.h) = %q, want .h", got)
	}
	if got := pathSuffix("a..h"); got != ".h" {
		t.Errorf("pathSuffix(a..h) = %q, want .h", got)
	}
	if got := pathStem("a..h"); got != "a." {
		t.Errorf("pathStem(a..h) = %q, want a.", got)
	}
	if got := pathStem("a."); got != "a." {
		t.Errorf("pathStem(a.) = %q, want a.", got)
	}
	if got := pathSuffix("a.h.txt"); got != ".txt" {
		t.Errorf("pathSuffix(a.h.txt) = %q, want .txt (last suffix wins)", got)
	}
	if isHeader("a.h.txt") || isHeader("libs/m/src/README") || isHeader("libs/m/src/a.c") || isHeader("a.HPP") {
		t.Error("a doubled suffix, a suffixless file, a C source, or an uppercase suffix is not a header")
	}
	if got := pathStem("libs/m/src/widget.h"); got != "widget" {
		t.Errorf("pathStem(widget.h) = %q", got)
	}
}

func TestPathName(t *testing.T) {
	if pathName("libs/m/src/a.h") != "a.h" || pathName("a.h") != "a.h" {
		t.Error("pathName takes the final component")
	}
	if pathName("libs/m/src/") != "src" {
		t.Error("pathName ignores a trailing slash")
	}
}

func TestIsInternalPins(t *testing.T) {
	if isInternal("libs/m/src/widget_internal_extra.h") {
		t.Error("the marker must END the stem, not merely appear in it")
	}
	if !isInternal("libs/m/src/_internal.h") {
		t.Error("a stem that is exactly the marker counts")
	}
	if isInternal("libs/m/src/widget_INTERNAL.h") {
		t.Error("the marker is case sensitive")
	}
	if isInternal("libs/m/src/.h") {
		t.Error(".h has no suffix, so the whole name is the stem and cannot end in the marker")
	}
}

func TestGoverningDirPins(t *testing.T) {
	if governingDir("libs/m/a.h") != "" || !underSrc("/home/x/repo/libs/m/src/a.h") {
		t.Error("an absolute path walks the same way; no ancestor means out of the rule")
	}
	if governingDir("a.h") != "" || governingDir("libs/m/src") != "" {
		t.Error("a bare filename and a path whose own name is src have no parent components")
	}
	if underSrc("libs/m/srcs/a.h") || underSrc("libs/m/source/a.h") || underSrc("libs/m/SRC/a.h") {
		t.Error("component matching is exact and case sensitive")
	}
	if !underSrc("libs/m/inc/sub/src/a.h") {
		t.Error("a deeper src condemns a header below a higher inc")
	}
	if !underSrc("libs/m/src/a/b/c/a.h") {
		t.Error("a src component deep in the path still governs")
	}
	if governingDir("libs/m/inc/a.h") != "inc" || underSrc("libs/m/inc/a.h") {
		t.Error("a header under inc/ is public")
	}
}

func TestBuildRulesPins(t *testing.T) {
	for _, name := range []string{"build-cov", "build_host", "cmake-build-debug"} {
		if !isBuildDirName(name) {
			t.Errorf("isBuildDirName(%q) should be true", name)
		}
	}
	if isBuildOutput("scripts/build/src/a.h") || isBuildOutput("libs/m/build/src/a.h") {
		t.Error("a deeper build directory only counts under a build-tree root")
	}
	for _, root := range []string{"docs", "examples", "local-poc", "port", "tests", "tools", "apps"} {
		if !isBuildOutput(root + "/m/build/src/a.h") {
			t.Errorf("build-tree root %s not honoured", root)
		}
	}
	for _, path := range []string{"libs/m/CMakeFiles/src/a.h", "libs/m/__pycache__/a.h", "libs/m/.zig-cache/a.h", "libs/m/_deps/a.h", "libs/m/node_modules/a.h"} {
		if !isBuildOutput(path) {
			t.Errorf("tool output dir not matched at depth: %s", path)
		}
	}
	if isBuildOutput("libs/m/src/build") || isBuildOutput("CMakeFiles") {
		t.Error("a FILE named build or CMakeFiles is not a build tree: the last component is never examined")
	}
	if stripSlashes("///a/b//") != "a/b" || stripSlashes("///") != "" {
		t.Error("stripSlashes trims both ends")
	}
	// "/repository/..." must not lose "/repo" as a prefix.
	if isBuildOutputPath("/repository/libs/m/src/a.h", "/repo") {
		t.Error("a repo root that is a bare prefix must not be stripped")
	}
	if got := relativeTo("/repository/src/a.h", "/repo"); got != "/repository/src/a.h" {
		t.Errorf("relativeTo bare prefix = %q", got)
	}
}

func TestExcludeFragmentPins(t *testing.T) {
	if !isExcluded("/repo/nested/libs/third_party/v/src/a.h", "/repo") {
		t.Error("the fragment match is a substring, so depth does not matter")
	}
	if isExcluded("/repo/libs/ra8_net/src/a.h", "/repo") {
		t.Error("a first-party header is in scope")
	}
	if isExcluded("/repo/libs/third_partyish/src/a.h", "/repo") {
		t.Error("a lookalike vendored name without the trailing slash stays in scope")
	}
}

func TestOffenderOrdering(t *testing.T) {
	got := auditTargets([]string{
		"/repo/libs/z/src/z.h",
		"/repo/libs/a/src/a.h",
		"/repo/libs/m/src/m.h",
	}, "/repo")
	want := []string{"libs/a/src/a.h", "libs/m/src/m.h", "libs/z/src/z.h"}
	if len(got.offenders) != 3 {
		t.Fatalf("want 3 offenders, got %d", len(got.offenders))
	}
	for i := range want {
		if got.offenders[i] != want[i] {
			t.Errorf("offender[%d] = %q, want %q", i, got.offenders[i], want[i])
		}
	}
	// Code-point order, so capitals lead and the underscore sits between.
	names := []string{"b.h", "A.h", "a.h", "_x.h", "B.h"}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
	wantOrder := []string{"A.h", "B.h", "_x.h", "a.h", "b.h"}
	for i := range wantOrder {
		if names[i] != wantOrder[i] {
			t.Fatalf("code-point order wrong: %v", names)
		}
	}
	if names := []string{"src/ab.h", "src/a.h"}; !(names[0] > names[1]) {
		t.Error("a shared prefix sorts shorter first")
	}
}

func TestAuditPins(t *testing.T) {
	onlySrc := auditTargets([]string{
		"/repo/libs/m/src/a_internal.h",
		"/repo/libs/m/inc/b.h",
		"/repo/libs/m/c.h",
	}, "/repo")
	if onlySrc.scanned != 1 || len(onlySrc.offenders) != 0 {
		t.Errorf("only headers under src/ are counted: %+v", onlySrc)
	}
	misplaced := auditTargets([]string{"/repo/libs/m/src/widget.h"}, "/repo")
	if misplaced.offenders[0] != "libs/m/src/widget.h" {
		t.Errorf("misplaced header should render repo-relative: %q", misplaced.offenders[0])
	}
	empty := auditTargets(nil, "/repo")
	if empty.scanned != 0 || censusOk(empty.scanned, false) {
		t.Error("an empty target list audits clean and vacuous")
	}
	nested := auditTargets([]string{"/repo/libs/m/src/sub/inc/public.h"}, "/repo")
	if nested.scanned != 0 {
		t.Error("a nested inc keeps a header out of the count entirely")
	}
	if minPrivateHeaders != 100 || !censusOk(minPrivateHeaders, false) {
		t.Error("the whole-tree floor is 100 and a sweep at the floor passes")
	}
}

func TestRendererBytes(t *testing.T) {
	root := t.TempDir()
	var out, errb bytes.Buffer

	// Collapsed census, exact line.
	Run(context.Background(), root, nil, &out, &errb)
	if got := errb.String(); got != "check_header_file_placement.py: whole-tree scan reached only 0 private header(s), below floor 100\n" {
		t.Errorf("collapsed line = %q", got)
	}

	// Clean line, exact.
	out.Reset()
	errb.Reset()
	os.MkdirAll(filepath.Join(root, "src"), 0o755)
	os.WriteFile(filepath.Join(root, "src", "w.h"), []byte("#pragma once\n"), 0o644)
	os.WriteFile(filepath.Join(root, "src", "w_internal.h"), []byte("#pragma once\n"), 0o644)
	if got := Run(context.Background(), root, []string{"src/w_internal.h"}, &out, &errb); got != 0 {
		t.Fatalf("clean run exit %d", got)
	}
	if got := out.String(); got != "check_header_file_placement.py: 1 src/ header(s) scanned, all module-private (*_internal.h).\n" {
		t.Errorf("clean line = %q", got)
	}

	// Offender report keeps the blank line the format string carried and
	// ends with the guidance block.
	out.Reset()
	errb.Reset()
	if got := Run(context.Background(), root, []string{"src/w.h"}, &out, &errb); got != 1 {
		t.Fatalf("offender run exit %d", got)
	}
	body := errb.String()
	if !strings.HasPrefix(body, "check_header_file_placement.py: 1 src/ header(s) are not *_internal.h:\n\n  src/w.h\n\n") {
		t.Errorf("offender report header = %q", body)
	}
	if !strings.HasSuffix(body, "waiver marker -- placement is the contract.\n") {
		t.Errorf("offender report should end with the guidance block: %q", body)
	}
	for _, needle := range []string{"move it to the", "rename it '*_internal.h'", "There is no"} {
		if !strings.Contains(body, needle) {
			t.Errorf("guidance missing %q", needle)
		}
	}

	// The selftest pass line is exact.
	out.Reset()
	errb.Reset()
	if got := Run(context.Background(), root, []string{"--selftest"}, &out, &errb); got != 0 {
		t.Fatalf("selftest exit %d", got)
	}
	if got := out.String(); got != "check_header_file_placement.py --selftest: PASS (fire, quiet, tests, exclusions)\n" {
		t.Errorf("selftest pass line = %q", got)
	}
}

func TestConstantTables(t *testing.T) {
	if len(scanRoots) != 6 || scanRoots[0] != "libs" || scanRoots[5] != "tests" {
		t.Errorf("scan roots: %v", scanRoots)
	}
	if len(headerSuffixes) != 4 {
		t.Errorf("header suffixes: %v", headerSuffixes)
	}
	if len(excludeFragments) != 3 {
		t.Errorf("exclude fragments: %v", excludeFragments)
	}
}

func TestGlobPins(t *testing.T) {
	if !matchesHeaderGlob("libs/m/src/a..h") || matchesHeaderGlob("libs/m/src/a.h.txt") || matchesHeaderGlob("libs/m/src/a.H") {
		t.Error("glob agrees with the suffix rule on ordinary names")
	}
	if matchesHeaderGlob("libs/a.h/src/widget.c") {
		t.Error("the glob reads the name, not the directories above it")
	}
}
