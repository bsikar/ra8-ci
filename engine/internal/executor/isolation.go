package executor

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

const sandboxLauncher = "/usr/bin/bwrap"
const sandboxToolchain = "/opt/ra8-ci-tools"

type sandboxConfig struct {
	toolchain string
}

var sandboxSystemTrees = []string{"/usr", "/bin", "/lib", "/lib64"}

// CheckIsolation rejects credentials under any path supplied to the sandbox.
// The worker image must keep toolchains in its system directories.
func CheckIsolation(root, keyFile, toolchain string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("%w: isolated execution requires Linux", ErrUnsupportedOS)
	}
	if root == "/" {
		return fmt.Errorf("%w: sandbox checkout is the filesystem root", ErrUnsafeEnvironment)
	}
	file, err := os.Stat(sandboxLauncher)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%w: isolated execution requires the installed /usr/bin/bwrap", ErrToolMissing)
	}
	key, err := filepath.Abs(keyFile)
	if err != nil {
		return fmt.Errorf("resolve worker TLS key: %w", err)
	}
	mounts := append([]string{root}, sandboxSystemTrees...)
	if toolchain != "" {
		if err := validateSandboxToolchain(root, toolchain); err != nil {
			return err
		}
		mounts = append(mounts, toolchain)
	}
	for _, mount := range mounts {
		if _, err := os.Stat(mount); os.IsNotExist(err) && mount != root && mount != toolchain {
			continue
		} else if err != nil {
			return err
		}
		within, err := isWithin(mount, key)
		if err != nil {
			return err
		}
		if within {
			return fmt.Errorf("%w: worker TLS key is inside a sandbox mount", ErrUnsafeEnvironment)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, sandboxLauncher, append(sandboxArgs(root, toolchain), "--", "/usr/bin/true")...)
	command.Env = []string{}
	if err := command.Run(); err != nil {
		return fmt.Errorf("%w: Linux sandbox startup failed: %v", ErrUnsafeEnvironment, err)
	}
	return nil
}

func validateSandboxToolchain(root, toolchain string) error {
	resolved, err := filepath.EvalSymlinks(toolchain)
	if err != nil || toolchain == "/" || !filepath.IsAbs(toolchain) || resolved != toolchain {
		return fmt.Errorf("%w: toolchain must be a canonical absolute directory", ErrUnsafeEnvironment)
	}
	dir, err := os.Stat(toolchain)
	if err != nil {
		return err
	}
	if !dir.IsDir() || dir.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: toolchain directory is not protected from group or other writes", ErrUnsafeEnvironment)
	}
	for _, pair := range [][2]string{{root, toolchain}, {toolchain, root}} {
		overlap, err := isWithin(pair[0], pair[1])
		if err != nil {
			return err
		}
		if overlap {
			return fmt.Errorf("%w: toolchain and checkout must not overlap", ErrUnsafeEnvironment)
		}
	}
	bin, err := os.Stat(filepath.Join(toolchain, "bin"))
	if err != nil || !bin.IsDir() {
		return fmt.Errorf("%w: toolchain must supply a bin directory", ErrUnsafeEnvironment)
	}
	return nil
}

// RunIsolated executes the reviewed task in Linux namespaces, mounting only
// the selected checkout, the system tooling and a fresh scratch directory.
func RunIsolated(ctx context.Context, root, toolchain string, task catalog.Task, stdout, stderr io.Writer, stepWriters ...func(string) (io.Writer, io.Writer)) (Result, error) {
	if runtime.GOOS != "linux" {
		return Result{}, ErrUnsupportedOS
	}
	return runReviewed(ctx, root, task, nil, &sandboxConfig{toolchain: toolchain}, stdout, stderr, stepWriters...)
}

func sandboxArgs(root, toolchain string) []string {
	searchPath := "/usr/local/bin:/usr/bin:/bin"
	if toolchain != "" {
		searchPath = sandboxToolchain + "/bin:" + searchPath
	}
	argv := []string{
		"--unshare-all", "--unshare-user", "--disable-userns", "--unshare-net", "--new-session", "--die-with-parent", "--cap-drop", "ALL",
		"--clearenv", "--setenv", "PATH", searchPath,
		"--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp", "--setenv", "GOTOOLCHAIN", "local",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--hostname", "ra8-ci",
	}
	for _, mount := range sandboxSystemTrees {
		argv = append(argv, "--ro-bind-try", mount, mount)
	}
	if toolchain != "" {
		argv = append(argv, "--ro-bind", toolchain, sandboxToolchain)
	}
	return append(argv, "--bind", root, "/workspace", "--chdir", "/workspace")
}

func sandboxStep(root string, step catalog.Step, config *sandboxConfig) ([]string, error) {
	argv := sandboxArgs(root, config.toolchain)
	if _, ok := dispatchedGate(step.Program); ok {
		executable, err := os.Executable()
		if err != nil {
			return nil, err
		}
		if err := checkProgramIsOutsideTheCheckout(root, executable); err != nil {
			return nil, err
		}
		argv = append(argv, "--ro-bind", executable, "/ra8-ci", "--", "/ra8-ci", "exec-gate", step.Program)
	} else {
		switch step.Program {
		case catalog.DispatchShell, catalog.DispatchZig:
			argv = append(argv, "--", "/usr/bin/env", step.Program)
		default:
			return nil, ErrUnreviewedTask
		}
	}
	return append(argv, step.Args...), nil
}

// RunGateStep is the subprocess entry for a reviewed built-in gate.
func RunGateStep(ctx context.Context, root, program string, args []string, stdout, stderr io.Writer) (int, error) {
	gate, ok := dispatchedGate(program)
	if !ok {
		return 2, ErrUnreviewedTask
	}
	if err := catalog.ValidateStepDispatch(catalog.Step{Program: program, Args: args}); err != nil {
		return 2, err
	}
	return gate(ctx, root, args, stdout, stderr), nil
}
