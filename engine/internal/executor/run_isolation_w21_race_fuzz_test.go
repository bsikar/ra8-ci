// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

func w21MakeTestRepoAndCatalog(t *testing.T, extraTaskJSON string) (string, *catalog.Catalog, string, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	scriptsDir := filepath.Join(root, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(scriptsDir, "ci.sh"), []byte("#!/bin/sh\necho ok \"$@\"\n"), 0o755); err != nil {
		t.Fatalf("write ci.sh: %v", err)
	}

	tasks := []string{
		`{"name":"runner-clock-w21","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":30,"board_policy":"none","steps":[{"name":"clock","program":"ra8ci:runner-clock","args":["--selftest"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}`,
		`{"name":"ascii-w21","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":30,"board_policy":"none","steps":[{"name":"ascii","program":"ra8ci:runner-clock","args":["--selftest"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}`,
		`{"name":"non-safe-w21","version":1,"tier":"required","scope":"runner","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":30,"board_policy":"none","steps":[{"name":"clock","program":"ra8ci:runner-clock","args":["--selftest"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}`,
	}
	if extraTaskJSON != "" {
		tasks = append(tasks, extraTaskJSON)
	}
	raw := []byte(`{"schema_version":1,"tasks":[` + strings.Join(tasks, ",") + `]}`)
	canon, err := catalog.CanonicalJSON(raw)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	sum := sha256.Sum256(canon)
	digest := hex.EncodeToString(sum[:])

	catPath := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.WriteFile(catPath, raw, 0o600); err != nil {
		t.Fatalf("write catalog: %v", err)
	}
	defs, err := catalog.Parse(raw, digest)
	if err != nil {
		t.Fatalf("catalog.Parse: %v", err)
	}
	return root, defs, catPath, digest
}

func TestExecutorRunRunWithArgumentsAndFrontDoorW21(t *testing.T) {
	root, defs, catPath, digest := w21MakeTestRepoAndCatalog(t, "")
	clockTask, ok := defs.Task("runner-clock-w21")
	if !ok {
		t.Fatal("missing runner-clock-w21")
	}
	nonSafeTask, ok := defs.Task("non-safe-w21")
	if !ok {
		t.Fatal("missing non-safe-w21")
	}

	// Missing catalog env fails closed on Run and RunWithArguments.
	t.Setenv("RA8_CI_CATALOG_FILE", "")
	t.Setenv("RA8_CI_CATALOG_SHA256", "")
	if _, err := Run(context.Background(), root, clockTask, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCatalog) {
		t.Fatalf("Run without catalog env = %v, want ErrInvalidCatalog", err)
	}
	if _, err := RunWithArguments(context.Background(), root, clockTask, nil, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCatalog) {
		t.Fatalf("RunWithArguments without catalog env = %v, want ErrInvalidCatalog", err)
	}

	// Configure pinned catalog env and exercise Run + RunWithArguments.
	t.Setenv("RA8_CI_CATALOG_FILE", catPath)
	t.Setenv("RA8_CI_CATALOG_SHA256", digest)

	var outBuf, errBuf bytes.Buffer
	res, err := Run(context.Background(), root, clockTask, &outBuf, &errBuf)
	if err != nil || res.ExitCode != 0 || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 {
		t.Fatalf("Run(runner-clock-w21) = (%+v, %v), stderr=%q", res, err, errBuf.String())
	}

	stepHits := 0
	res, err = RunWithArguments(context.Background(), root, clockTask, nil, io.Discard, io.Discard, func(step string) (io.Writer, io.Writer) {
		stepHits++
		return io.Discard, io.Discard
	})
	if err != nil || res.ExitCode != 0 || stepHits != 1 {
		t.Fatalf("RunWithArguments(custom writer) = (%+v, %v), stepHits=%d", res, err, stepHits)
	}

	// Guard rails on runReviewedWithCatalog & checkoutRoot.
	if _, err := RunWithCatalog(context.Background(), "", defs, clockTask, nil, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCheckout) {
		t.Fatalf("empty root err = %v", err)
	}
	if _, err := RunWithCatalog(context.Background(), "relative/path", defs, clockTask, nil, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCheckout) {
		t.Fatalf("relative root err = %v", err)
	}
	if _, err := RunWithCatalog(context.Background(), t.TempDir(), defs, clockTask, nil, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCheckout) {
		t.Fatalf("missing .git root err = %v", err)
	}
	if _, err := RunWithCatalog(context.Background(), root, defs, nonSafeTask, nil, io.Discard, io.Discard); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("non-safe-local task err = %v, want ErrUnreviewedTask", err)
	}
	if _, err := RunWithCatalog(context.Background(), root, defs, clockTask, nil, io.Discard, io.Discard, nil); err == nil {
		t.Fatal("nil step writer selector must fail")
	}
	noopWriter := func(string) (io.Writer, io.Writer) { return io.Discard, io.Discard }
	if _, err := RunWithCatalog(context.Background(), root, defs, clockTask, nil, io.Discard, io.Discard, noopWriter, noopWriter); err == nil {
		t.Fatal("two step writer selectors must fail")
	}
	if _, err := RunWithCatalog(context.Background(), root, defs, clockTask, map[string]string{"bogus": "1"}, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCatalog) {
		t.Fatalf("undeclared arg err = %v, want ErrInvalidCatalog", err)
	}

	// boundStep validation.
	bs, err := boundStep(catalog.Step{Name: "s1", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}}, nil)
	if err != nil || len(bs.Args) != 1 || bs.Args[0] != "--selftest" {
		t.Fatalf("boundStep valid = (%+v, %v)", bs, err)
	}
	if _, err := boundStep(catalog.Step{Name: "s1", Program: "ra8ci:runner-clock", Args: []string{"bad\x00arg"}}, nil); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("boundStep bad arg = %v, want ErrUnreviewedTask", err)
	}

	// gateRefusedBeforeStart: live, cancelled, deadline exceeded.
	if _, refused := gateRefusedBeforeStart(context.Background()); refused {
		t.Fatal("live context should not refuse gate")
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, refused := gateRefusedBeforeStart(cancelCtx); !refused || !r.Cancelled || r.TimedOut || r.ExitCode != noChildExit {
		t.Fatalf("cancelled gateRefusedBeforeStart = (%+v, %v)", r, refused)
	}
	dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dlCancel()
	if r, refused := gateRefusedBeforeStart(dlCtx); !refused || !r.TimedOut || r.Cancelled || r.ExitCode != noChildExit {
		t.Fatalf("deadline gateRefusedBeforeStart = (%+v, %v)", r, refused)
	}

	// Pre-cancelled context into RunWithCatalog refuses gate before start with noChildExit.
	res, err = RunWithCatalog(cancelCtx, root, defs, clockTask, nil, io.Discard, io.Discard)
	if err != nil || !res.Cancelled {
		t.Fatalf("pre-cancelled RunWithCatalog = (%+v, %v)", res, err)
	}
}

func TestExecutorPathsEnvResolveProgramAndIsolationW21(t *testing.T) {
	root, defs, catPath, digest := w21MakeTestRepoAndCatalog(t, "")
	clockTask, _ := defs.Task("runner-clock-w21")

	// resolveTaskProgram branches.
	if _, err := resolveTaskProgram(root, ""); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("empty program err = %v", err)
	}
	if _, err := resolveTaskProgram(root, "definitely-missing-binary-w21-xyz"); !errors.Is(err, ErrToolMissing) {
		t.Fatalf("missing PATH program err = %v", err)
	}
	if _, err := resolveTaskProgram(root, "../escape.sh"); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("traversal program err = %v", err)
	}
	if _, err := resolveTaskProgram(root, "scripts/does-not-exist.sh"); !errors.Is(err, ErrToolMissing) {
		t.Fatalf("missing relative program err = %v", err)
	}
	if _, err := resolveTaskProgram(root, "scripts/subdir"); !errors.Is(err, ErrToolMissing) {
		t.Fatalf("missing subdir err = %v", err)
	}
	subDir := filepath.Join(root, "scripts", "adir")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir adir: %v", err)
	}
	if _, err := resolveTaskProgram(root, "scripts/adir"); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("directory as program err = %v, want ErrUnreviewedTask", err)
	}
	nonExec := filepath.Join(root, "scripts", "nonexec.sh")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatalf("write nonexec: %v", err)
	}
	if runtime.GOOS != "windows" {
		if _, err := resolveTaskProgram(root, "scripts/nonexec.sh"); !errors.Is(err, ErrUnreviewedTask) {
			t.Fatalf("non-executable program err = %v, want ErrUnreviewedTask", err)
		}
	}
	resolved, err := resolveTaskProgram(root, "scripts/ci.sh")
	if err != nil || !strings.HasSuffix(resolved, filepath.Join("scripts", "ci.sh")) {
		t.Fatalf("valid relative program = (%q, %v)", resolved, err)
	}
	// Symlink escaping checkout must be rejected.
	outsideFile := filepath.Join(t.TempDir(), "outside.sh")
	if err := os.WriteFile(outsideFile, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	escapeLink := filepath.Join(root, "scripts", "escape.sh")
	if err := os.Symlink(outsideFile, escapeLink); err == nil {
		if _, err := resolveTaskProgram(root, "scripts/escape.sh"); !errors.Is(err, ErrUnsafeEnvironment) {
			t.Fatalf("symlink escape program err = %v, want ErrUnsafeEnvironment", err)
		}
	}
	// Absolute program inside checkout must be rejected.
	if _, err := resolveTaskProgram(root, resolved); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("abs program inside checkout err = %v, want ErrUnsafeEnvironment", err)
	}

	// checkEnvironmentPathValue, normalizeEnvironmentKey, resolvePath, cleanEnvironment.
	if normalizeEnvironmentKey("Path", "windows") != "PATH" || normalizeEnvironmentKey("Path", "linux") != "Path" {
		t.Fatal("normalizeEnvironmentKey mismatch")
	}
	if err := checkEnvironmentPathValue(root, "HOME", "relative/dir"); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("relative HOME err = %v", err)
	}
	if err := checkEnvironmentPathValue(root, "USERPROFILE", filepath.Join(root, "inside")); err != nil {
		t.Fatalf("USERPROFILE bypass err = %v", err)
	}
	if err := checkEnvironmentPathValue(root, "HOME", filepath.Join(root, "inside")); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("HOME inside checkout err = %v", err)
	}
	if err := checkEnvironmentPathValue(root, "HOME", t.TempDir()); err != nil {
		t.Fatalf("HOME outside checkout err = %v", err)
	}
	// resolvePath: not-yet-created leaf under existing dir vs crossing a regular file.
	missingLeaf := filepath.Join(root, "nonexistent", "leaf")
	if rp, err := resolvePath(missingLeaf); err != nil || !strings.HasSuffix(rp, filepath.Join("nonexistent", "leaf")) {
		t.Fatalf("resolvePath(missingLeaf) = (%q, %v)", rp, err)
	}
	crossFile := filepath.Join(nonExec, "child")
	if _, err := resolvePath(crossFile); err == nil {
		t.Fatal("resolvePath crossing regular file must fail")
	}
	env, err := cleanEnvironment(root)
	if err != nil || len(env) == 0 {
		t.Fatalf("cleanEnvironment = (%d entries, %v)", len(env), err)
	}

	// validateSandboxToolchain, CheckIsolation, sandboxStep, RunGateStep, RunIsolated.
	if err := validateSandboxToolchain(root, "relative/tc"); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("relative toolchain err = %v", err)
	}
	if err := validateSandboxToolchain(root, "/"); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("root toolchain err = %v", err)
	}
	tcDir := t.TempDir()
	tcReal, err := filepath.EvalSymlinks(tcDir)
	if err != nil {
		t.Fatalf("EvalSymlinks tcDir: %v", err)
	}
	if err := os.Chmod(tcReal, 0o755); err != nil {
		t.Fatalf("chmod tcReal: %v", err)
	}
	// Missing bin/ fails.
	if err := validateSandboxToolchain(root, tcReal); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("toolchain without bin err = %v", err)
	}
	if err := os.Mkdir(filepath.Join(tcReal, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := validateSandboxToolchain(root, tcReal); err != nil {
		t.Fatalf("valid toolchain err = %v", err)
	}
	// World-writable toolchain rejected.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tcReal, 0o777); err == nil {
			if err := validateSandboxToolchain(root, tcReal); !errors.Is(err, ErrUnsafeEnvironment) {
				t.Fatalf("writable toolchain err = %v", err)
			}
			_ = os.Chmod(tcReal, 0o755)
		}
	}
	// Toolchain overlapping checkout rejected.
	tcInside := filepath.Join(root, "tc")
	if err := os.MkdirAll(filepath.Join(tcInside, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir tcInside: %v", err)
	}
	tcInsideReal, _ := filepath.EvalSymlinks(tcInside)
	if err := validateSandboxToolchain(root, tcInsideReal); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("overlapping toolchain err = %v", err)
	}

	// CheckIsolation error paths.
	if err := CheckIsolation("/", filepath.Join(t.TempDir(), "k.pem"), ""); err == nil {
		t.Fatal("CheckIsolation('/') must fail")
	}
	if err := CheckIsolation(root, filepath.Join(root, "worker.key"), ""); err == nil {
		t.Fatal("CheckIsolation with key inside root must fail")
	}

	// sandboxStep branches.
	if argv, err := sandboxStep(root, catalog.Step{Name: "g", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}}, &sandboxConfig{toolchain: tcReal}); err != nil || len(argv) == 0 {
		t.Fatalf("sandboxStep gate = (%v, %v)", argv, err)
	}
	if argv, err := sandboxStep(root, catalog.Step{Name: "s", Program: catalog.DispatchShell, Args: []string{"scripts/ci.sh"}}, &sandboxConfig{}); err != nil || len(argv) == 0 {
		t.Fatalf("sandboxStep bash = (%v, %v)", argv, err)
	}
	if argv, err := sandboxStep(root, catalog.Step{Name: "z", Program: catalog.DispatchZig, Args: []string{"fmt", "--check", "."}}, &sandboxConfig{}); err != nil || len(argv) == 0 {
		t.Fatalf("sandboxStep zig = (%v, %v)", argv, err)
	}
	if _, err := sandboxStep(root, catalog.Step{Name: "u", Program: "python3", Args: []string{"-V"}}, &sandboxConfig{}); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("sandboxStep unknown err = %v", err)
	}

	// RunGateStep valid & error paths.
	if code, err := RunGateStep(context.Background(), root, "ra8ci:no-such-gate", nil, io.Discard, io.Discard); code != 2 || !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("RunGateStep unknown = (%d, %v)", code, err)
	}
	if code, err := RunGateStep(context.Background(), root, "ra8ci:runner-clock", []string{"--bogus-flag"}, io.Discard, io.Discard); code != 2 || err == nil {
		t.Fatalf("RunGateStep invalid args = (%d, %v)", code, err)
	}
	if code, err := RunGateStep(context.Background(), root, "ra8ci:runner-clock", []string{"--selftest"}, io.Discard, io.Discard); code != 0 || err != nil {
		t.Fatalf("RunGateStep selftest = (%d, %v)", code, err)
	}

	// RunIsolated with invalid catalog env fails cleanly without requiring bwrap.
	t.Setenv("RA8_CI_CATALOG_FILE", "")
	t.Setenv("RA8_CI_CATALOG_SHA256", "")
	if _, err := RunIsolated(context.Background(), root, tcReal, clockTask, io.Discard, io.Discard); err == nil {
		t.Fatal("RunIsolated without catalog env must fail")
	}

	// 8-goroutine -race stress across RunWithCatalog, RunGateStep, sandboxStep, resolveTaskProgram.
	t.Setenv("RA8_CI_CATALOG_FILE", catPath)
	t.Setenv("RA8_CI_CATALOG_SHA256", digest)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				res, err := RunWithCatalog(context.Background(), root, defs, clockTask, nil, io.Discard, io.Discard)
				if err != nil || res.ExitCode != 0 {
					t.Errorf("worker %d RunWithCatalog = (%+v, %v)", id, res, err)
				}
			} else {
				code, err := RunGateStep(context.Background(), root, "ra8ci:runner-clock", []string{"--selftest"}, io.Discard, io.Discard)
				if err != nil || code != 0 {
					t.Errorf("worker %d RunGateStep = (%d, %v)", id, code, err)
				}
			}
			_, _ = sandboxStep(root, catalog.Step{Name: "g", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}}, &sandboxConfig{toolchain: tcReal})
			_, _ = resolveTaskProgram(root, "scripts/ci.sh")
		}(i)
	}
	wg.Wait()
}

func FuzzExecutorPathsAndEnvW21(f *testing.F) {
	f.Add("scripts/ci.sh", "HOME", "/tmp/work", "linux")
	f.Add("../escape.sh", "Path", "relative", "windows")
	f.Add("", "USERPROFILE", "/usr/bin", "darwin")
	f.Add("ra8ci:runner-clock", "TMPDIR", "/var/tmp/nonexistent", "linux")

	root := f.TempDir()
	_ = os.Mkdir(filepath.Join(root, ".git"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "scripts"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "scripts", "ci.sh"), []byte("#!/bin/sh\n"), 0o755)

	f.Fuzz(func(t *testing.T, prog, key, val, goos string) {
		if len(prog) > 256 || len(key) > 64 || len(val) > 256 || len(goos) > 32 {
			return
		}
		if strings.ContainsRune(prog, 0) || strings.ContainsRune(val, 0) {
			return
		}
		_ = normalizeEnvironmentKey(key, goos)
		_ = checkEnvironmentPathValue(root, key, val)
		_, _ = resolveTaskProgram(root, prog)
		_, _ = sandboxStep(root, catalog.Step{Name: "f", Program: prog, Args: []string{"--selftest"}}, &sandboxConfig{})
		if strings.HasPrefix(val, "/") && len(val) < 128 {
			_, _ = resolvePath(val)
		}
	})
}
