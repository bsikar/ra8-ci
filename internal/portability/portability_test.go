// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package portability

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// writeTree lays a fixture checkout down under root, paths slash-separated.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const fixtureTable = "## Portability\n\n" +
	"| Library | Class | Decided by |\n|---|---|---|\n" +
	"| `ra8_fix` | portable | test |\n" +
	"| `ra8_clean` | portable | test |\n" +
	"| `ra8_hal` | RA8-only | test |\n"

// TestMain also serves as the Zig subprocess when selected by writeStubZig.
func TestMain(m *testing.M) {
	exit, fixture := os.LookupEnv("BENCHCI_TEST_ZIG_EXIT")
	if !fixture {
		os.Exit(m.Run())
	}
	code, err := strconv.Atoi(exit)
	if err != nil {
		panic(err)
	}
	if path := os.Getenv("BENCHCI_TEST_ZIG_ARGS"); path != "" {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			panic(err)
		}
		_, err = fmt.Fprintln(file, strings.Join(os.Args[1:], " "))
		closeErr := file.Close()
		if err != nil {
			panic(err)
		}
		if closeErr != nil {
			panic(closeErr)
		}
	}
	if os.Getenv("BENCHCI_TEST_ZIG_PRINT_LINES") == "1" {
		for line := 1; line <= 15; line++ {
			fmt.Printf("line%d\n", line)
		}
	}
	os.Exit(code)
}

func writeStubZig(t *testing.T, exit int, argsFile string, printLines bool) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("RA8_ZIG", executable)
	t.Setenv("BENCHCI_TEST_ZIG_EXIT", strconv.Itoa(exit))
	t.Setenv("BENCHCI_TEST_ZIG_ARGS", argsFile)
	lines := "0"
	if printLines {
		lines = "1"
	}
	t.Setenv("BENCHCI_TEST_ZIG_PRINT_LINES", lines)
}

func TestParseTableReadsClassificationRows(t *testing.T) {
	table, err := parseTable(fixtureTable)
	if err != nil {
		t.Fatalf("parseTable: %v", err)
	}
	if len(table) != 3 {
		t.Fatalf("table has %d rows, want 3", len(table))
	}
	if table["ra8_fix"] != "portable" || table["ra8_clean"] != "portable" {
		t.Fatalf("portable rows misread: %v", table)
	}
	if table["ra8_hal"] != "RA8-only" {
		t.Fatalf("RA8-only row misread: %v", table)
	}
}

func TestParseTableAcceptsPortThroughInterface(t *testing.T) {
	table, err := parseTable("## Portability\n\n| `ra8_if` | port-through-interface | test |\n")
	if err != nil {
		t.Fatalf("parseTable: %v", err)
	}
	if table["ra8_if"] != "port-through-interface" {
		t.Fatalf("class misread: %v", table)
	}
}

func TestParseTableStopsAtTheNextHeading(t *testing.T) {
	text := "## Portability\n\n| `ra8_fix` | portable | test |\n## Notes\n\n| `ra8_late` | portable | leaked |\n"
	table, err := parseTable(text)
	if err != nil {
		t.Fatalf("parseTable: %v", err)
	}
	if _, ok := table["ra8_late"]; ok {
		t.Fatalf("rows below the next heading leaked into the table: %v", table)
	}
}

func TestParseTableRefusesAMissingHeading(t *testing.T) {
	_, err := parseTable("# Portability (wrong heading level)\n\n| `ra8_fix` | portable | test |\n")
	if err == nil || err.Error() != "gate: no '## Portability' heading in libs/README.md" {
		t.Fatalf("missing heading error = %v, want the predecessor's message", err)
	}
}

func TestParseTableRefusesAnEmptyTable(t *testing.T) {
	_, err := parseTable("## Portability\n\nNothing classified here.\n")
	if err == nil || err.Error() != "gate: no classification rows parsed from libs/README.md" {
		t.Fatalf("empty table error = %v, want the predecessor's message", err)
	}
}

func TestSplitClassesSortsBothSides(t *testing.T) {
	portable, nonportable := splitClasses(map[string]string{
		"ra8_z": "portable", "ra8_a": "portable",
		"ra8_m": "RA8-only", "ra8_b": "port-through-interface",
	})
	if strings.Join(portable, ",") != "ra8_a,ra8_z" {
		t.Fatalf("portable order = %v", portable)
	}
	if strings.Join(nonportable, ",") != "ra8_b,ra8_m" {
		t.Fatalf("nonportable order = %v", nonportable)
	}
}

func TestForbiddenHeader(t *testing.T) {
	nonportable := []string{"ra8_hal", "ra8_io"}
	cases := []struct {
		header string
		want   string
	}{
		{"ra8_hal/x.h", "non-portable library ra8_hal"},
		{"ra8_hal.h", "non-portable library ra8_hal"},
		{"ra8_io.h", "non-portable library ra8_io"},
		{"ra8_io_helper.h", "non-portable library ra8_io"},
		{"stdlib.h", ""},
		{"ra8_core/thing.h", ""},
		{"cmsis.h", "vendor SDK header (cmsis)"},
		{"CMSIS_core.h", "vendor SDK header (CMSIS)"},
		{"core_cm4.h", "vendor SDK header (core_cm4)"},
		{"fsp_api.h", "vendor SDK header (fsp_)"},
		{"bsp_api.h", "vendor SDK header (bsp_)"},
		{"hal_data.h", "vendor SDK header (hal_data)"},
		{"r_ioport.h", "vendor SDK header (r_ioport)"},
	}
	for _, tc := range cases {
		if got := forbiddenHeader(tc.header, nonportable); got != tc.want {
			t.Errorf("forbiddenHeader(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestForbiddenHeaderPrefersTheLibraryOverTheVendor(t *testing.T) {
	got := forbiddenHeader("ra8_hal/cmsis.h", []string{"ra8_hal"})
	if got != "non-portable library ra8_hal" {
		t.Fatalf("library edge lost to the vendor scanner: %q", got)
	}
}

func TestScanFileReportsCIncludesWithLineNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.c")
	content := "#include <stdint.h>\n/* gap */\n#include \"ra8_hal/x.h\"\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := scanFile(path, "ra8_fix", []string{"ra8_hal"})
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want one", findings)
	}
	want := path + ":3: includes ra8_hal/x.h (non-portable library ra8_hal)"
	if findings[0] != want {
		t.Fatalf("finding = %q, want %q", findings[0], want)
	}
}

// The predecessor counts the line the regex's ^ lands on, and ^\s* can land
// on the blank line above the include: a blank line before the include
// reports it one line early. That is the reported number, so it is pinned.
func TestScanFileCountsFromTheLineTheCaretLandsOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quirk.c")
	if err := os.WriteFile(path, []byte("#include <stdint.h>\n\n#include \"ra8_hal/x.h\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := scanFile(path, "ra8_fix", []string{"ra8_hal"})
	if len(findings) != 1 || !strings.Contains(findings[0], path+":2: includes ra8_hal/x.h") {
		t.Fatalf("findings = %v, want the include reported from line 2", findings)
	}
}

func TestScanFileReportsZigImportsWithLineNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.zig")
	content := "const ok = @import(\"./ok.zig\");\n\nconst h = @import(\"ra8_hal\");\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := scanFile(path, "ra8_fix", []string{"ra8_hal"})
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want one; the relative import must be skipped", findings)
	}
	want := path + ":3: imports ra8_hal (non-portable library ra8_hal)"
	if findings[0] != want {
		t.Fatalf("finding = %q, want %q", findings[0], want)
	}
}

func TestScanFileReportsVendorImports(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vendor.zig")
	if err := os.WriteFile(path, []byte("const b = @import(\"bsp_api\");\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := scanFile(path, "ra8_fix", nil)
	want := path + ":1: imports bsp_api (vendor SDK module bsp_)"
	if len(findings) != 1 || findings[0] != want {
		t.Fatalf("findings = %v, want %q", findings, want)
	}
}

func TestScanFileReportsOnlyTheFirstVendorMatchPerImport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "double.zig")
	if err := os.WriteFile(path, []byte("const x = @import(\"bsp_api_cmsis\");\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := scanFile(path, "ra8_fix", nil)
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want exactly one vendor report per import", findings)
	}
	if !strings.Contains(findings[0], "(vendor SDK module bsp_)") {
		t.Fatalf("first vendor match lost: %q", findings[0])
	}
}

func TestScanFileUnreadableFileIsAFinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.c")
	findings := scanFile(path, "ra8_fix", nil)
	if len(findings) != 1 || !strings.Contains(findings[0], path+": unreadable (") {
		t.Fatalf("findings = %v, want an unreadable finding", findings)
	}
}

func TestPortableSourcesWalksSourcesAndPrunesBuildTrees(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"src/a.c":                   "int a;\n",
		"inc/b.h":                   "int b;\n",
		"src/c.zig":                 "pub const c = 1;\n",
		"src/notes.txt":             "not a source\n",
		"third_party/vendor.c":      "vendored\n",
		"src/third_party/vendor2.c": "vendored at depth\n",
		".zig-cache/ignored.zig":    "build cache\n",
		"zig-out/ignored.c":         "build output\n",
		"src/.git/ignored.c":        "never a source\n",
	})
	files := portableSources(root)
	var got []string
	for _, f := range files {
		rel, err := filepath.Rel(root, f)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, filepath.ToSlash(rel))
	}
	want := []string{"inc/b.h", "src/a.c", "src/c.zig"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("sources = %v, want %v (lexical, pruned)", got, want)
	}
}

func TestCollectIncDirsOrderAndTheIfFallback(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/ra8_a/inc/x.h": "",
		"libs/ra8_a/src/y.h": "",
		"libs/ra8_b/src/y.h": "",
		"libs/if/inc/z.h":    "",
	})
	incs := collectIncDirs(root, []string{"ra8_a", "ra8_b"})
	want := []string{
		filepath.Join(root, "libs", "ra8_a", "inc"),
		filepath.Join(root, "libs", "ra8_a", "src"),
		filepath.Join(root, "libs", "ra8_b", "src"),
		filepath.Join(root, "libs", "if", "inc"),
	}
	if len(incs) != len(want) {
		t.Fatalf("incs = %v, want %v", incs, want)
	}
	for i := range want {
		if incs[i] != want[i] {
			t.Fatalf("incs[%d] = %q, want %q", i, incs[i], want[i])
		}
	}
}

func TestCollectIncDirsWhenIfIsPortableItsRowSuppliesItsInc(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/ra8_a/inc/x.h": "",
		"libs/if/inc/z.h":    "",
	})
	incs := collectIncDirs(root, []string{"ra8_a", "if"})
	want := []string{
		filepath.Join(root, "libs", "ra8_a", "inc"),
		filepath.Join(root, "libs", "if", "inc"),
	}
	if len(incs) != len(want) || incs[0] != want[0] || incs[1] != want[1] {
		t.Fatalf("incs = %v, want %v: a portable if row carries its own inc", incs, want)
	}
}

func TestGateSilentFailsTheViolatingFixture(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":            fixtureTable,
		"libs/ra8_fix/src/bad.c":    "#include \"ra8_hal/x.h\"\n#include \"cmsis.h\"\n",
		"libs/ra8_fix/src/bad.zig":  "const h = @import(\"ra8_hal\");\n",
		"libs/ra8_clean/src/ok.zig": "const l = @import(\"./ok.zig\");\npub const x = l.x;\n",
	})
	if code := gateSilent(root); code != 1 {
		t.Fatalf("gateSilent = %d, want 1", code)
	}
}

func TestGateSilentPassesTheCleanFixture(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":            fixtureTable,
		"libs/ra8_fix/README.md":    "",
		"libs/ra8_clean/src/ok.zig": "const l = @import(\"./ok.zig\");\npub const x = l.x;\n",
		"libs/ra8_hal/README.md":    "",
	})
	if code := gateSilent(root); code != 0 {
		t.Fatalf("gateSilent = %d, want 0", code)
	}
}

func TestGateSilentFailsATableRowWithoutADirectory(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"libs/README.md": fixtureTable})
	if code := gateSilent(root); code != 1 {
		t.Fatalf("gateSilent = %d, want 1: the row has no directory", code)
	}
}

func TestRunSelftestPasses(t *testing.T) {
	var stdout, stderr strings.Builder
	if code := runSelftest(&stdout, &stderr); code != 0 {
		t.Fatalf("runSelftest = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(),
		"self-test: PASS, gate catches the violation and passes the clean lib") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunRefusesUnrecognizedArguments(t *testing.T) {
	var stdout, stderr strings.Builder
	code := Run(context.Background(), t.TempDir(), []string{"--selftest"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("Run = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unrecognized arguments: --selftest") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), usageLine) {
		t.Fatalf("usage line missing from %q", stderr.String())
	}
}

func TestRunPrintsHelpAndExitsClean(t *testing.T) {
	var stdout, stderr strings.Builder
	code := Run(context.Background(), t.TempDir(), []string{"--help"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("Run = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "--image-builds [LIB ...]") {
		t.Fatalf("help = %q", stdout.String())
	}
}

func TestRunRefusesInvalidInput(t *testing.T) {
	if code := Run(context.Background(), "", nil, os.Stdout, os.Stderr); code != 2 {
		t.Fatalf("Run with an empty root = %d, want 2", code)
	}
	var stderr strings.Builder
	if code := Run(context.Background(), t.TempDir(), nil, nil, &stderr); code != 2 {
		t.Fatalf("Run with no stdout = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "ra8ci portability: invalid input") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestParseArgsImageBuilds(t *testing.T) {
	p := parseArgs([]string{"--image-builds", "ra8_core", "ra8_xml"})
	if !p.imageSet || len(p.imageLibs) != 2 ||
		p.imageLibs[0] != "ra8_core" || p.imageLibs[1] != "ra8_xml" {
		t.Fatalf("parseArgs = %+v", p)
	}
	if p.bad != nil || p.selfTest || p.help {
		t.Fatalf("parseArgs = %+v", p)
	}
	bare := parseArgs([]string{"--image-builds"})
	if !bare.imageSet || len(bare.imageLibs) != 0 {
		t.Fatalf("bare --image-builds = %+v, want the flag set with no libs", bare)
	}
	afterFlag := parseArgs([]string{"--image-builds", "ra8_core", "--self-test"})
	if len(afterFlag.imageLibs) != 1 || !afterFlag.selfTest {
		t.Fatalf("parseArgs = %+v, want the lib list to stop at the next flag", afterFlag)
	}
}

func TestRunGateSendsTheTableErrorToStderr(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"libs/README.md": "# not the heading\n"})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root, nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("Run = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(),
		"gate: no '## Portability' heading in libs/README.md") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if stdout.String() != "" {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
}

func TestRunGateCannotReadTheTable(t *testing.T) {
	var stdout, stderr strings.Builder
	code := Run(context.Background(), t.TempDir(), nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("Run = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "gate: cannot read libs/README.md") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunGateNamesAnUnknownImageBuildLibrary(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"libs/README.md": fixtureTable})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root,
		[]string{"--image-builds", "ra8_ghost"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("Run = %d, want 1", code)
	}
	want := "gate: --image-builds names portable libraries without a build.zig: ra8_ghost"
	if !strings.Contains(stdout.String(), want) {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestRunGateAstCheckFailureIsRecorded(t *testing.T) {
	writeStubZig(t, 1, "", false)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":         fixtureTable,
		"libs/ra8_fix/src/a.zig": "pub const a = 1;\n",
	})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root, nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("Run = %d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "gate: zig ast-check 1 files") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "zig ast-check failed (exit 1)") {
		t.Fatalf("finding missing from %q", stdout.String())
	}
}

func TestRunGateAMissingToolchainIsExitTwo(t *testing.T) {
	t.Setenv("RA8_ZIG", filepath.Join(t.TempDir(), "no-such-zig"))
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":         fixtureTable,
		"libs/ra8_fix/src/a.zig": "pub const a = 1;\n",
	})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root, nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("Run = %d, want 1: a failed ast-check is a finding, not a crash", code)
	}
	if !strings.Contains(stdout.String(), "zig ast-check failed (exit 2)") {
		t.Fatalf("finding missing from %q", stdout.String())
	}
}

func TestRunGateCCompilePassesTheRealFlags(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args.log")
	writeStubZig(t, 0, argsFile, false)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":                       fixtureTable,
		"libs/ra8_fix/inc/x.h":                 "",
		"libs/ra8_fix/src/a.c":                 "int a;\n",
		"libs/ra8_clean/README.md":             "",
		"libs/ra8_hal/README.md":               "",
		"libs/if/inc/i.h":                      "",
		"tools/portability_gate_libc/string.h": "",
	})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("Run = %d, want 0; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "gate: c compile host: 1/1 clean") ||
		!strings.Contains(stdout.String(), "gate: c compile riscv32: 1/1 clean") ||
		!strings.Contains(stdout.String(), "gate: c compile thumbv7em: 1/1 clean") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	logged, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("the stub saw no invocations: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	if len(lines) != 3 {
		t.Fatalf("stub saw %d invocations, want 3: %q", len(lines), logged)
	}
	for _, line := range lines {
		for _, flag := range []string{
			"-std=c2x", "-include", "stdbool.h",
			"-I" + filepath.Join(root, "libs", "ra8_fix", "inc"),
			"-I" + filepath.Join(root, "libs", "if", "inc"),
		} {
			if !strings.Contains(line, flag) {
				t.Fatalf("invocation %q lacks %q", line, flag)
			}
		}
	}
	if !strings.Contains(lines[1], "-target riscv32-freestanding-eabi") ||
		!strings.Contains(lines[1], "-I"+filepath.Join(root, "tools", "portability_gate_libc")) {
		t.Fatalf("riscv32 invocation = %q", lines[1])
	}
	if !strings.Contains(lines[2], "-target thumb-freestanding-eabi") ||
		!strings.Contains(lines[2], "-mcpu=cortex_m4") {
		t.Fatalf("thumbv7em invocation = %q", lines[2])
	}
	if strings.Contains(lines[0], "-target") {
		t.Fatalf("the host target must keep the real headers: %q", lines[0])
	}
}

func TestRunGateCCompileFailureIsRecorded(t *testing.T) {
	writeStubZig(t, 4, "", false)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":       fixtureTable,
		"libs/ra8_fix/src/a.c": "int a;\n",
	})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root, nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("Run = %d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "gate: c compile host: 0/1 clean") ||
		!strings.Contains(stdout.String(), "zig cc compile host failed (exit 4)") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestImageBuildPhaseCarriesTheLastDozenLines(t *testing.T) {
	writeStubZig(t, 3, "", true)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":         fixtureTable,
		"libs/ra8_fix/build.zig": "",
	})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root, []string{"--image-builds"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("Run = %d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "gate: image build ra8_fix riscv32: FAILED (exit 3)") ||
		!strings.Contains(stdout.String(), "gate: image build ra8_fix thumbv7em: FAILED (exit 3)") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	for _, line := range []string{"    line4", "    line15"} {
		if !strings.Contains(stdout.String(), line) {
			t.Fatalf("carried output missing %q", line)
		}
	}
	if strings.Contains(stdout.String(), "    line3\n") {
		t.Fatalf("more than the last dozen lines were carried: %q", stdout.String())
	}
}

func TestImageBuildPhaseCleanRunsDefaultToEveryBuildZigLib(t *testing.T) {
	writeStubZig(t, 0, "", false)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":           fixtureTable,
		"libs/ra8_fix/README.md":   "",
		"libs/ra8_clean/build.zig": "",
		"libs/ra8_hal/README.md":   "",
	})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root, []string{"--image-builds"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("Run = %d, want 0; stdout: %s stderr: %s", code, stdout.String(), stderr.String())
	}
	// The bare flag defaults to every portable lib with a build.zig, here
	// exactly ra8_clean, and it builds clean for both targets.
	out := stdout.String()
	if !strings.Contains(out, "gate: image build ra8_clean riscv32: clean") ||
		!strings.Contains(out, "gate: image build ra8_clean thumbv7em: clean") {
		t.Fatalf("stdout = %q", out)
	}
	if strings.Contains(out, "image build ra8_fix") || strings.Contains(out, "image build ra8_hal") {
		t.Fatalf("libs without a build.zig must not be built: %q", out)
	}
	if !strings.Contains(out, "gate: 1 portable libs carry a build.zig") {
		t.Fatalf("stdout = %q", out)
	}
	if !strings.Contains(out, "gate: PASS, portable rows hold their edges") {
		t.Fatalf("stdout = %q", out)
	}
}

func TestImageBuildPhaseExplicitSubsetRunsInCliOrder(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "image.log")
	writeStubZig(t, 0, argsFile, false)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"libs/README.md":           fixtureTable,
		"libs/ra8_fix/build.zig":   "",
		"libs/ra8_clean/build.zig": "",
	})
	var stdout, stderr strings.Builder
	code := Run(context.Background(), root,
		[]string{"--image-builds", "ra8_clean", "ra8_fix"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("Run = %d, want 0; stdout: %s", code, stdout.String())
	}
	out := stdout.String()
	if strings.Index(out, "ra8_clean riscv32") > strings.Index(out, "ra8_fix riscv32") {
		t.Fatalf("library order lost: %q", out)
	}
	logged, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("the stub saw no invocations: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	// build.zig files are .zig files, so the ast-check phase runs first,
	// then the two image targets per library in CLI order.
	if len(lines) != 6 {
		t.Fatalf("stub saw %d invocations, want 6: %q", len(lines), logged)
	}
	for _, line := range lines[2:] {
		if !strings.Contains(line, "-Doptimize=ReleaseSmall") || !strings.Contains(line, "--cache-dir /tmp/ra8-gate-cache") {
			t.Fatalf("invocation = %q", line)
		}
	}
	if !strings.Contains(lines[2], "-Dtarget=riscv32-freestanding-none") ||
		!strings.Contains(lines[3], "-Dtarget=thumb-freestanding-eabi") ||
		!strings.Contains(lines[3], "-Dcpu=cortex_m4") {
		t.Fatalf("ra8_clean target flags wrong: %q", lines[2:4])
	}
	if !strings.Contains(lines[4], "-Dtarget=riscv32-freestanding-none") ||
		!strings.Contains(lines[5], "-Dtarget=thumb-freestanding-eabi") {
		t.Fatalf("ra8_fix target flags wrong: %q", lines[4:6])
	}
}
