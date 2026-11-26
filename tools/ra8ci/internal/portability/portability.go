// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package portability enforces the library classification table published in
// libs/README.md (RA8FW-618 slice 1): portable libraries hold their edges.
// Ported from tools/check_portability.py (RA8FW-618 slice 2): the table
// parser, the import-edge scan, the zig ast-check phase, the three-target
// throwaway C compile and the --image-builds phase live here; the argv
// membrane and self-test in this file's Run. The gate semantics are the
// predecessor's, byte for byte where they are observable: the "gate:" output
// lines, the finding strings, the exit contract (0 clean, 1 findings, 2 an
// argv or usage error).
//
// The zig toolchain resolves exactly as the script did: RA8_ZIG names a
// pinned or out-of-PATH install, and "zig" is the fallback. That resolution
// is environment-dependent, which is why the catalog side of this gate
// (RA8CI-178's checks::portability-image-builds) stays gated on RA8FW-1001
// like regen-drift; the tool itself has no opinion about it.
package portability

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// maxWorkers mirrors the predecessor's ThreadPoolExecutor(max_workers=8)
	// for the ast-check and compile pools.
	maxWorkers = 8
	// gateTimeout is the subprocess budget for ast-check and zig cc; Python's
	// run(timeout=120).
	gateTimeout = 120 * time.Second
	// imageBuildTimeout is the budget for a per-lib freestanding image build;
	// Python's image_build_phase run(timeout=600).
	imageBuildTimeout = 600 * time.Second
	// maxFindingsShown is how many findings print before the "and N more"
	// line; the predecessor prints findings[:80].
	maxFindingsShown = 80
)

// vendoredDirs and skipDirs are the walk exclusions: vendored trees and build
// artifacts never carry a portable library's own edges.
var vendoredDirs = map[string]bool{
	"netxduo": true, "threadx": true, "third_party": true,
	"vendored": true, "external": true, "freertos": true,
}

var skipDirs = func() map[string]bool {
	set := map[string]bool{}
	for name := range vendoredDirs {
		set[name] = true
	}
	for _, name := range []string{".git", ".zig-cache", "zig-out", "zig-pkg"} {
		set[name] = true
	}
	return set
}()

var (
	// includeRe is the C include scanner; the group keeps " and > out and is
	// stripped before use.
	includeRe = regexp.MustCompile(`(?m)^\s*#\s*include\s*[<"]([^">\n]+)[">]`)
	// importRe is the Zig module import scanner.
	importRe = regexp.MustCompile(`@import\(\s*"([^"]+)"\s*\)`)
	// vendorRe matches vendor SDK headers and modules by substring,
	// case-insensitively (FSP, BSP, CMSIS, core_cm*, hal_data, r_ioport).
	vendorRe = regexp.MustCompile(`(?i)(fsp_|bsp_|cmsis|core_cm[0-9]|hal_data|r_ioport)`)
	// rowRe is one classification-table row: `| \`lib\` | class |`.
	rowRe = regexp.MustCompile(`^\|\s*` + "`" + `([^` + "`" + `]+)` + "`" + `\s*\|\s*(portable|port-through-interface|RA8-only)\s*\|`)
)

// targetSpec is one throwaway-object compile target. Freestanding targets get
// the gate's minimal libc-header shim (tools/portability_gate_libc): a real
// port supplies its own libc, so the gate checks ISA and semantics
// portability, not libc availability. The host target keeps the real headers.
type targetSpec struct {
	name   string
	target string
	mcpu   string
	stubs  bool
}

// targets iterates in the predecessor's dict order: host, riscv32, thumbv7em.
var targets = []targetSpec{
	{name: "host"},
	{name: "riscv32", target: "riscv32-freestanding-eabi", stubs: true},
	{name: "thumbv7em", target: "thumb-freestanding-eabi", mcpu: "cortex_m4", stubs: true},
}

// imageTargets is the RA8FW-1068 companion phase's build matrix, the
// proof-port recipe verified 2026-10-26: ra8_core and ra8_xml both build
// clean ReleaseSmall archives for these two targets.
var imageTargets = []struct {
	name  string
	extra []string
}{
	{"riscv32", []string{"-Dtarget=riscv32-freestanding-none"}},
	{"thumbv7em", []string{"-Dtarget=thumb-freestanding-eabi", "-Dcpu=cortex_m4"}},
}

const usageLine = "usage: check_portability.py [-h] [--self-test] [--image-builds [LIB ...]]"

const helpText = usageLine + `

RA8FW-618 slice 2 portability gate

options:
  -h, --help            show this help message and exit
  --self-test           build a throwaway repo skeleton; the gate must catch
                        a violation and pass a clean lib
  --image-builds [LIB ...]
                        also build the named portable libraries' real
                        freestanding images (default: every portable library
                        with a build.zig); slow
`

type parsedArgs struct {
	help      bool
	selfTest  bool
	imageSet  bool
	imageLibs []string
	bad       []string
}

// parseArgs is the predecessor's argparse surface: --self-test (store_true),
// --image-builds with an optional library list, -h/--help, and nothing else.
// An unrecognized token is reported the way argparse reports it, all of them
// in one error.
func parseArgs(args []string) parsedArgs {
	var p parsedArgs
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-h", "--help":
			p.help = true
		case "--self-test":
			p.selfTest = true
		case "--image-builds":
			p.imageSet = true
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				p.imageLibs = append(p.imageLibs, args[i+1])
				i++
			}
		default:
			p.bad = append(p.bad, args[i])
		}
	}
	return p
}

// zigBin resolves the toolchain the way the script did: RA8_ZIG names a
// pinned or out-of-PATH install, "zig" is the fallback.
func zigBin() string {
	if z := os.Getenv("RA8_ZIG"); z != "" {
		return z
	}
	return "zig"
}

// parseTable reads the ## Portability table into {lib: class}. The two
// failure strings are the predecessor's SystemExit messages, printed to
// stderr with exit 1 by Run.
func parseTable(readmeText string) (map[string]string, error) {
	lines := strings.Split(readmeText, "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "## Portability" {
			start = i
			break
		}
	}
	if start == -1 {
		return nil, errors.New("gate: no '## Portability' heading in libs/README.md")
	}
	table := map[string]string{}
	for _, line := range lines[start+1:] {
		if strings.HasPrefix(line, "#") {
			break
		}
		if m := rowRe.FindStringSubmatch(line); m != nil {
			table[m[1]] = m[2]
		}
	}
	if len(table) == 0 {
		return nil, errors.New("gate: no classification rows parsed from libs/README.md")
	}
	return table, nil
}

// splitClasses sorts the table into the portable set and everything else,
// both in the predecessor's sorted order.
func splitClasses(table map[string]string) (portable, nonportable []string) {
	for name, class := range table {
		if class == "portable" {
			portable = append(portable, name)
		} else {
			nonportable = append(nonportable, name)
		}
	}
	sort.Strings(portable)
	sort.Strings(nonportable)
	return portable, nonportable
}

// forbiddenHeader reports why a C include names a non-portable library or a
// vendor header, or "" when it is clean.
func forbiddenHeader(header string, nonportable []string) string {
	first := strings.SplitN(header, "/", 2)[0]
	stem := first
	if strings.HasSuffix(first, ".h") {
		stem = first[:len(first)-2]
	}
	for _, lib := range nonportable {
		if strings.HasPrefix(header, lib+"/") || first == lib {
			return "non-portable library " + lib
		}
		if stem == lib || strings.HasPrefix(stem, lib+"_") {
			return "non-portable library " + lib
		}
	}
	if m := vendorRe.FindStringSubmatch(header); m != nil {
		return fmt.Sprintf("vendor SDK header (%s)", m[1])
	}
	return ""
}

// scanFile returns one finding per violating include or import in one source
// file. Relative Zig imports (./ and ../) are project-internal and skip the
// edge check; a non-portable library match wins over the vendor scanner, and
// the vendor scanner reports only its first match per import.
func scanFile(path, lib string, nonportable []string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("%s: unreadable (%v)", path, err)}
	}
	text := string(bytes.ToValidUTF8(data, []byte("\uFFFD")))
	var findings []string
	ext := filepath.Ext(path)
	switch ext {
	case ".c", ".h":
		for _, loc := range includeRe.FindAllStringSubmatchIndex(text, -1) {
			header := strings.TrimSpace(text[loc[2]:loc[3]])
			why := forbiddenHeader(header, nonportable)
			if why == "" {
				continue
			}
			line := strings.Count(text[:loc[0]], "\n") + 1
			findings = append(findings,
				fmt.Sprintf("%s:%d: includes %s (%s)", path, line, header, why))
		}
	case ".zig":
		for _, loc := range importRe.FindAllStringSubmatchIndex(text, -1) {
			imp := text[loc[2]:loc[3]]
			if strings.HasPrefix(imp, "./") || strings.HasPrefix(imp, "../") {
				continue
			}
			line := strings.Count(text[:loc[0]], "\n") + 1
			edge := false
			for _, lib2 := range nonportable {
				if imp == lib2 || strings.HasPrefix(imp, lib2+"/") {
					findings = append(findings,
						fmt.Sprintf("%s:%d: imports %s (non-portable library %s)", path, line, imp, lib2))
					edge = true
					break
				}
			}
			if edge {
				continue
			}
			if vm := vendorRe.FindStringSubmatch(imp); vm != nil {
				findings = append(findings,
					fmt.Sprintf("%s:%d: imports %s (vendor SDK module %s)", path, line, imp, vm[1]))
			}
		}
	}
	return findings
}

// portableSources walks a library directory for its .c, .h and .zig files,
// pruning the vendored and build trees wherever they appear. The walk is
// lexical, which makes the finding order deterministic.
func portableSources(libDir string) []string {
	var files []string
	filepath.WalkDir(libDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // the predecessor's os.walk swallows read errors too
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".c", ".h", ".zig":
			files = append(files, path)
		}
		return nil
	})
	return files
}

// collectIncDirs gathers the include roots the C compile passes: each
// portable library's inc/ then src/, then libs/if/inc when "if" itself is
// not a portable row.
func collectIncDirs(root string, portableNames []string) []string {
	var incs []string
	for _, lib := range portableNames {
		for _, sub := range []string{"inc", "src"} {
			p := filepath.Join(root, "libs", lib, sub)
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				incs = append(incs, p)
			}
		}
	}
	p := filepath.Join(root, "libs", "if", "inc")
	if info, err := os.Stat(p); err == nil && info.IsDir() && !containsStr(portableNames, "if") {
		incs = append(incs, p)
	}
	return incs
}

func containsStr(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// runCmd is the predecessor's run(): the exit code, and stdout followed by
// stderr as one string. A spawn failure or a timeout is exit 2 with the
// error's text.
func runCmd(ctx context.Context, env []string, cwd string, timeout time.Duration, cmd ...string) (int, string) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(runCtx, cmd[0], cmd[1:]...)
	if cwd != "" {
		command.Dir = cwd
	}
	command.Env = env
	var outBuf, errBuf bytes.Buffer
	command.Stdout = &outBuf
	command.Stderr = &errBuf
	err := command.Run()
	if runCtx.Err() != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return 2, fmt.Sprintf("'%s' timed out after %s", cmd[0], timeout)
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), outBuf.String() + errBuf.String()
		}
		return 2, err.Error()
	}
	return 0, outBuf.String() + errBuf.String()
}

// parallelOrdered maps fn over items with at most n concurrent workers and
// returns the results in input order, the ordering pool.map preserved.
func parallelOrdered[T any, R any](n int, items []T, fn func(T) R) []R {
	results := make([]R, len(items))
	if len(items) == 0 {
		return results
	}
	workers := n
	if workers > len(items) {
		workers = len(items)
	}
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				results[i] = fn(items[i])
			}
		}()
	}
	for i := range items {
		idx <- i
	}
	close(idx)
	wg.Wait()
	return results
}

// Run is the whole gate, minus the process shell: the table parse, the
// import-edge scan, the zig ast-check phase, the three-target throwaway C
// compile, the --image-builds phase and the self-test, over the repository
// root. The exit contract is the predecessor's: 0 clean, 1 findings, 2 an
// argv or usage error.
func Run(ctx context.Context, root string, args []string, stdout, stderr io.Writer) int {
	if ctx == nil || root == "" || stdout == nil || stderr == nil {
		// The refusal cannot be announced down a writer the caller did not
		// supply: printing first is what turned a missing stderr into a
		// crash instead of the exit status this gate promises.
		if stderr != nil {
			fmt.Fprintln(stderr, "ra8ci portability: invalid input")
		}
		return 2
	}
	parsed := parseArgs(args)
	switch {
	case parsed.help:
		fmt.Fprint(stdout, helpText)
		return 0
	case len(parsed.bad) > 0:
		fmt.Fprintln(stderr, usageLine)
		fmt.Fprintf(stderr, "check_portability.py: error: unrecognized arguments: %s\n",
			strings.Join(parsed.bad, " "))
		return 2
	case parsed.selfTest:
		return runSelftest(stdout, stderr)
	default:
		return runGate(ctx, root, parsed.imageLibs, parsed.imageSet, stdout, stderr)
	}
}

// runGate is main()'s body: the table, the edge scan, the ast-check pool,
// the three-target compile pool, the optional image-build phase, and the
// findings render.
func runGate(ctx context.Context, root string, imageLibs []string, imageSet bool, stdout, stderr io.Writer) int {
	readmeText, err := os.ReadFile(filepath.Join(root, "libs", "README.md"))
	if err != nil {
		fmt.Fprintf(stderr, "gate: cannot read libs/README.md: %v\n", err)
		return 1
	}
	table, err := parseTable(string(readmeText))
	if err != nil {
		// The predecessor raised SystemExit with this string: stderr, exit 1.
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	portable, nonportable := splitClasses(table)
	fmt.Fprintf(stdout, "gate: %d rows; %d portable, %d non-portable\n",
		len(table), len(portable), len(nonportable))

	var findings []string
	var zigFiles, cFiles, buildZigLibs []string
	for _, lib := range portable {
		d := filepath.Join(root, "libs", lib)
		info, statErr := os.Stat(d)
		if statErr != nil || !info.IsDir() {
			findings = append(findings, fmt.Sprintf("libs/%s: table row has no directory", lib))
			continue
		}
		if _, err := os.Stat(filepath.Join(d, "build.zig")); err == nil {
			buildZigLibs = append(buildZigLibs, lib)
		}
		for _, f := range portableSources(d) {
			findings = append(findings, scanFile(f, lib, nonportable)...)
			switch filepath.Ext(f) {
			case ".zig":
				zigFiles = append(zigFiles, f)
			case ".c":
				cFiles = append(cFiles, f)
			}
		}
	}
	fmt.Fprintf(stdout, "gate: edge scan %d portable libs (%d zig, %d c files)\n",
		len(portable), len(zigFiles), len(cFiles))

	zig := zigBin()
	env := os.Environ()

	if len(zigFiles) > 0 {
		codes := parallelOrdered(maxWorkers, zigFiles, func(f string) int {
			code, _ := runCmd(ctx, env, "", gateTimeout, zig, "ast-check", f)
			return code
		})
		for i, code := range codes {
			if code != 0 {
				findings = append(findings,
					fmt.Sprintf("%s: zig ast-check failed (exit %d)", zigFiles[i], code))
			}
		}
		fmt.Fprintf(stdout, "gate: zig ast-check %d files\n", len(zigFiles))
	}

	if len(cFiles) > 0 {
		incs := collectIncDirs(root, portable)
		objDir := "/tmp/ra8-gate-objs"
		if err := os.MkdirAll(objDir, 0o755); err != nil {
			findings = append(findings, fmt.Sprintf("%s: mkdir failed (%v)", objDir, err))
		} else {
			for _, spec := range targets {
				cmdBase := []string{zig, "cc", "-c", "-std=c2x", "-include", "stdbool.h"}
				if spec.target != "" {
					cmdBase = append(cmdBase, "-target", spec.target)
				}
				if spec.mcpu != "" {
					cmdBase = append(cmdBase, "-mcpu="+spec.mcpu)
				}
				for _, inc := range incs {
					cmdBase = append(cmdBase, "-I"+inc)
				}
				if spec.stubs {
					cmdBase = append(cmdBase, "-I"+filepath.Join(root, "tools", "portability_gate_libc"))
				}
				bad := 0
				codes := parallelOrdered(maxWorkers, cFiles, func(f string) int {
					out := filepath.Join(objDir,
						strings.TrimSuffix(filepath.Base(f), filepath.Ext(f))+"-"+spec.name+".o")
					// A throwaway object instead of -fsyntax-only: this
					// zig's -fsyntax-only still emits an object and then
					// fails its cache rename, so plain -c is the honest
					// check.
					code, _ := runCmd(ctx, env, "", gateTimeout,
						append(append([]string{}, cmdBase...), "-o", out, f)...)
					return code
				})
				for i, code := range codes {
					if code != 0 {
						findings = append(findings,
							fmt.Sprintf("%s: zig cc compile %s failed (exit %d)", cFiles[i], spec.name, code))
						bad++
					}
				}
				fmt.Fprintf(stdout, "gate: c compile %s: %d/%d clean\n",
					spec.name, len(cFiles)-bad, len(cFiles))
			}
		}
	}

	fmt.Fprintf(stdout, "gate: %d portable libs carry a build.zig\n", len(buildZigLibs))
	if imageSet {
		libs := imageLibs
		if len(libs) == 0 {
			libs = buildZigLibs
		}
		findings = append(findings, imageBuildPhase(ctx, root, zig, env, libs, buildZigLibs, stdout)...)
	}

	if len(findings) > 0 {
		fmt.Fprintf(stdout, "gate: FAIL, %d finding(s):\n", len(findings))
		shown := findings
		if len(shown) > maxFindingsShown {
			shown = shown[:maxFindingsShown]
		}
		for _, f := range shown {
			fmt.Fprintf(stdout, "  %s\n", f)
		}
		if len(findings) > maxFindingsShown {
			fmt.Fprintf(stdout, "  ... and %d more\n", len(findings)-maxFindingsShown)
		}
		return 1
	}
	fmt.Fprint(stdout, "gate: PASS, portable rows hold their edges\n")
	return 0
}

// imageBuildPhase is the RA8FW-1068 companion phase: each named library's
// real freestanding image builds, where ARM-only asm that survives a
// throwaway-object compile fails at the actual instruction. Findings name
// the failing target and carry the build output's last dozen lines.
func imageBuildPhase(ctx context.Context, root, zig string, env []string, libs, buildZigLibs []string, stdout io.Writer) []string {
	known := map[string]bool{}
	for _, lib := range buildZigLibs {
		known[lib] = true
	}
	var unknown []string
	for _, lib := range libs {
		if !known[lib] {
			unknown = append(unknown, lib)
		}
	}
	if len(unknown) > 0 {
		return []string{fmt.Sprintf(
			"gate: --image-builds names portable libraries without a build.zig: %s",
			strings.Join(unknown, ", "))}
	}

	lcache := "/tmp/ra8-gate-cache"
	env = append(append([]string{}, env...), "ZIG_GLOBAL_CACHE_DIR=/tmp/ra8-gate-global-cache")
	var findings []string
	for _, lib := range libs {
		d := filepath.Join(root, "libs", lib)
		for _, t := range imageTargets {
			cmd := []string{zig, "build", "-Doptimize=ReleaseSmall"}
			cmd = append(cmd, t.extra...)
			cmd = append(cmd, "--cache-dir", lcache)
			code, out := runCmd(ctx, env, d, imageBuildTimeout, cmd...)
			if code == 0 {
				fmt.Fprintf(stdout, "gate: image build %s %s: clean\n", lib, t.name)
				continue
			}
			fmt.Fprintf(stdout, "gate: image build %s %s: FAILED (exit %d)\n", lib, t.name, code)
			findings = append(findings, fmt.Sprintf(
				"libs/%s: %s freestanding image build failed (exit %d)", lib, t.name, code))
			out = strings.Trim(out, "\r\n")
			if out != "" {
				lines := strings.Split(out, "\n")
				if len(lines) > 12 {
					lines = lines[len(lines)-12:]
				}
				for _, line := range lines {
					findings = append(findings, "    "+line)
				}
			}
		}
	}
	return findings
}

// runSelftest is the predecessor's self_test: a throwaway repo skeleton the
// gate must fail (a portable lib reaching ra8_hal and a vendor header) and
// then pass once the violations leave, edge scan only, output discarded.
func runSelftest(stdout, stderr io.Writer) int {
	tmp, err := os.MkdirTemp("", "ra8_gate_selftest_")
	if err != nil {
		fmt.Fprintf(stderr, "self-test: could not create fixture: %v\n", err)
		return 2
	}
	defer os.RemoveAll(tmp)

	if err := os.MkdirAll(filepath.Join(tmp, "libs", "ra8_fix", "src"), 0o755); err != nil {
		fmt.Fprintf(stderr, "self-test: could not create fixture: %v\n", err)
		return 2
	}
	if err := os.MkdirAll(filepath.Join(tmp, "libs", "ra8_clean", "src"), 0o755); err != nil {
		fmt.Fprintf(stderr, "self-test: could not create fixture: %v\n", err)
		return 2
	}
	table := "## Portability\n\n" +
		"| Library | Class | Decided by |\n|---|---|---|\n" +
		"| `ra8_fix` | portable | self-test |\n" +
		"| `ra8_clean` | portable | self-test |\n" +
		"| `ra8_hal` | RA8-only | self-test |\n"
	if err := os.WriteFile(filepath.Join(tmp, "libs", "README.md"), []byte(table), 0o644); err != nil {
		fmt.Fprintf(stderr, "self-test: could not create fixture: %v\n", err)
		return 2
	}
	badDir := filepath.Join(tmp, "libs", "ra8_fix", "src")
	if err := os.WriteFile(filepath.Join(badDir, "bad.c"),
		[]byte("#include \"ra8_hal/x.h\"\n#include \"cmsis.h\"\n"), 0o644); err != nil {
		fmt.Fprintf(stderr, "self-test: could not create fixture: %v\n", err)
		return 2
	}
	if err := os.WriteFile(filepath.Join(badDir, "bad.zig"),
		[]byte("const h = @import(\"ra8_hal\");\n"), 0o644); err != nil {
		fmt.Fprintf(stderr, "self-test: could not create fixture: %v\n", err)
		return 2
	}
	if err := os.WriteFile(filepath.Join(tmp, "libs", "ra8_clean", "src", "ok.zig"),
		[]byte("const l = @import(\"./ok.zig\");\npub const x = l.x;\n"), 0o644); err != nil {
		fmt.Fprintf(stderr, "self-test: could not create fixture: %v\n", err)
		return 2
	}

	codeBad := gateSilent(tmp)
	os.Remove(filepath.Join(badDir, "bad.c"))
	os.Remove(filepath.Join(badDir, "bad.zig"))
	codeClean := gateSilent(tmp)

	if codeBad != 1 {
		fmt.Fprintf(stdout, "self-test: FAIL, expected the fixture to fail (exit 1), got %d\n", codeBad)
		return 2
	}
	if codeClean != 0 {
		fmt.Fprintf(stdout, "self-test: FAIL, expected the clean lib to pass (exit 0), got %d\n", codeClean)
		return 2
	}
	fmt.Fprintln(stdout, "self-test: PASS, gate catches the violation and passes the clean lib")
	return 0
}

// gateSilent is the predecessor's real_gate behind a redirected stdout: the
// table and the edge scan over the portable rows, nothing else.
func gateSilent(root string) int {
	readmeText, err := os.ReadFile(filepath.Join(root, "libs", "README.md"))
	if err != nil {
		return 1
	}
	table, err := parseTable(string(readmeText))
	if err != nil {
		return 1
	}
	portable, nonportable := splitClasses(table)
	var findings []string
	for _, lib := range portable {
		d := filepath.Join(root, "libs", lib)
		info, statErr := os.Stat(d)
		if statErr != nil || !info.IsDir() {
			findings = append(findings, fmt.Sprintf("libs/%s: table row has no directory", lib))
			continue
		}
		for _, f := range portableSources(d) {
			findings = append(findings, scanFile(f, lib, nonportable)...)
		}
	}
	if len(findings) > 0 {
		return 1
	}
	return 0
}
