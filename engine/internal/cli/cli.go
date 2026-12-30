// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package cli implements the ra8-ci command surface: the dispatch table, the
// usage line, and every top-level command the controller serves, including
// the local task path. The controller is Linux-only; the repository root's
// main.go is the thin build entry that hands os.Args[1:] here (RA8CI-140).
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/asciigate"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/committerms"
	_ "github.com/bsikar/ra8-ci/engine/internal/containerdriver"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/newlinegate"
	"github.com/bsikar/ra8-ci/engine/internal/runnerclock"
	"github.com/bsikar/ra8-ci/engine/internal/sincegate"
	"github.com/bsikar/ra8-ci/engine/internal/source"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/staleness"
	"github.com/bsikar/ra8-ci/engine/internal/testsreadme"
	"github.com/bsikar/ra8-ci/engine/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Build metadata populated at link time via -ldflags
// "-X github.com/bsikar/ra8-ci/engine/internal/cli.BuildVersion=... -X github.com/bsikar/ra8-ci/engine/internal/cli.BuildCommit=...".
var (
	BuildVersion = "dev"
	BuildCommit  = "unknown"
)

func versionString() string {
	ver := strings.TrimSpace(BuildVersion)
	if ver == "" {
		ver = "dev"
	}
	commit := strings.TrimSpace(BuildCommit)
	if commit == "" || commit == "unknown" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, s := range info.Settings {
				if s.Key == "vcs.revision" && strings.TrimSpace(s.Value) != "" {
					commit = strings.TrimSpace(s.Value)
					if len(commit) > 12 {
						commit = commit[:12]
					}
					break
				}
			}
		}
	}
	if commit == "" {
		commit = "unknown"
	}
	return fmt.Sprintf("ra8-ci %s (commit %s)", ver, commit)
}

func versionCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		fmt.Fprintln(stderr, "ra8-ci:", err)
		return 2
	} else if helped {
		return 0
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ra8-ci: version takes no positional arguments")
		return 2
	}
	fmt.Fprintln(stdout, versionString())
	return 0
}

// parseFlagSet parses args into fs without swallowing --help/-h output into
// io.Discard. When help is requested it writes the rendered usage and flag
// defaults to helpOut and returns (true, nil). On non-help parse errors it
// returns (false, err) without double-printing to stderr.
func parseFlagSet(fs *flag.FlagSet, args []string, helpOut io.Writer) (bool, error) {
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if helpOut == nil {
				helpOut = os.Stderr
			}
			_, _ = helpOut.Write(buf.Bytes())
			return true, nil
		}
		return false, err
	}
	return false, nil
}

func isHelpArg(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "-help"
}

// Main is the program entry: the root main.go hands os.Args[1:] here. It
// installs the interrupt handlers run expects and answers with the exit
// status.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args)
}

// usageLine is the front door: everything ra8-ci dispatches, named once.
//
// It is built from the dispatch table rather than restated here. It was
// restated and it drifted, twice over: the GitHub half named ten subcommands
// while sixteen were dispatched (#1628), and the top-level half never named
// board-agent at all.
func usageLine() string {
	commands := topLevelCommands()
	named := make([]string, 0, len(commands)+1)
	named = append(named, "<task>")
	for _, command := range commands {
		named = append(named, command.Usage)
	}
	return "usage: ra8-ci " + strings.Join(named, "|")
}

// githubUsageNames states each GitHub subcommand the way it is typed.
func githubUsageNames() []string {
	subcommands := githubSubcommands()
	named := make([]string, 0, len(subcommands))
	for _, subcommand := range subcommands {
		named = append(named, "github "+subcommand.Name)
	}
	return named
}

// topLevelCommand is one thing ra8-ci dispatches, named the way it is typed.
//
// Usage states the command with its arguments, as the front door prints it,
// and begins with Name: a command cannot be dispatched under one name and
// stated under another.
type topLevelCommand struct {
	Name  string
	Usage string
	Run   func(ctx context.Context, args []string) int
}

// topLevelCommands is the one list: what run dispatches and what the usage
// states. The order is the order an operator meets these, deliberately not
// alphabetical.
//
// Run is handed the arguments after the command name, and answers with the
// exit status, so a command that ends in an error states it through
// reportError rather than through a tail the table cannot see.
func topLevelCommands() []topLevelCommand {
	return []topLevelCommand{
		{Name: "init", Usage: "init [--dir PATH] [--force]", Run: func(ctx context.Context, args []string) int {
			return initCommand(ctx, args, os.Stdout, os.Stderr)
		}},
		{Name: "doctor", Usage: "doctor [--json] [--mcp-url URL] [--strict-ra8]", Run: func(ctx context.Context, args []string) int {
			return doctorCommand(ctx, args, os.Stdout, os.Stderr)
		}},
		{Name: "version", Usage: "version", Run: func(_ context.Context, args []string) int {
			return versionCommand(args, os.Stdout, os.Stderr)
		}},
		{Name: "tasks", Usage: "tasks [--digest|--json]", Run: func(_ context.Context, args []string) int {
			cat, err := loadLocalCatalog()
			if err != nil {
				return reportError(err)
			}
			err = tasksCommand(os.Stdout, cat, args)
			if errors.Is(err, errTasksUsage) {
				return usageError(err.Error())
			}
			return reportError(err)
		}},
		{Name: "server", Usage: "server", Run: func(ctx context.Context, args []string) int {
			if len(args) != 0 {
				return usageError("server takes no arguments")
			}
			return reportError(serve(ctx))
		}},
		{Name: "cache-server", Usage: "cache-server [--listen ADDR]", Run: func(ctx context.Context, args []string) int {
			return reportError(cacheServerCommand(ctx, args))
		}},
		{Name: "cache", Usage: "cache <seed|prefetch|sync|pkg-get|pkg-put|artifact-get|artifact-put|get|put|metrics|mint-token>", Run: func(ctx context.Context, args []string) int {
			return reportError(cacheCommand(ctx, args))
		}},
		{Name: "deps", Usage: "deps <materialize>", Run: func(ctx context.Context, args []string) int {
			return reportError(depsCommand(ctx, args))
		}},
		{Name: "exec-gate", Usage: "exec-gate PROGRAM [ARG...]", Run: func(ctx context.Context, args []string) int {
			if len(args) == 0 {
				return usageError("exec-gate requires a reviewed gate name")
			}
			root, err := os.Getwd()
			if err != nil {
				return reportError(err)
			}
			code, err := executor.RunGateStep(ctx, root, args[0], args[1:], os.Stdout, os.Stderr)
			if err != nil {
				return reportError(err)
			}
			return code
		}},
		{Name: "agent", Usage: "agent [--reservation <id>]", Run: func(ctx context.Context, args []string) int {
			return agentCommand(ctx, args)
		}},
		{Name: "board-agent", Usage: "board-agent", Run: func(ctx context.Context, args []string) int {
			if len(args) != 0 {
				return usageError("board-agent takes no arguments")
			}
			return reportError(runBoardAgent(ctx))
		}},
		{Name: "sync", Usage: "sync", Run: func(ctx context.Context, args []string) int {
			if len(args) != 0 {
				return usageError("sync takes no arguments")
			}
			return reportError(syncLocalRuns(ctx))
		}},
		{Name: "github", Usage: strings.Join(githubUsageNames(), "|"), Run: func(ctx context.Context, args []string) int {
			return reportError(githubCommand(ctx, args))
		}},
		{Name: "board", Usage: boardUsage(), Run: func(ctx context.Context, args []string) int {
			return reportError(boardCommand(ctx, args))
		}},
		{Name: "hil", Usage: hilUsage(), Run: func(ctx context.Context, args []string) int {
			return reportError(hilCommand(ctx, args))
		}},
		{Name: "ascii", Usage: "ascii [--check] [--all|PATH]", Run: func(ctx context.Context, args []string) int {
			return runCheckoutGate(ctx, "ascii", args, asciigate.Run)
		}},
		{Name: "since", Usage: "since [--all|FILE...]", Run: func(ctx context.Context, args []string) int {
			return runCheckoutGate(ctx, "since", args, sincegate.Run)
		}},
		{Name: "final-newline", Usage: "final-newline [FILE...]", Run: func(ctx context.Context, args []string) int {
			return runCheckoutGate(ctx, "final-newline", args, newlinegate.Run)
		}},
		{Name: "runner-clock", Usage: "runner-clock [--repo OWNER/REPO] [--runs N] [--hours N]", Run: func(ctx context.Context, args []string) int {
			return runnerclock.Run(ctx, args, os.Stdout, os.Stderr)
		}},
		{Name: "tests-readme", Usage: "tests-readme [--selftest]", Run: func(ctx context.Context, args []string) int {
			return runCheckoutGate(ctx, "tests-readme", args, testsreadme.Run)
		}},
		{Name: "staleness", Usage: "staleness [--inventory PATH] [--json] [--authority NAME] [--only-stale] [--selftest]", Run: func(ctx context.Context, args []string) int {
			return staleness.Run(ctx, args, os.Stdout, os.Stderr)
		}},
		{Name: "inclusive-terminology-commits", Usage: "inclusive-terminology-commits [--selftest]", Run: func(ctx context.Context, args []string) int {
			if len(args) == 0 {
				return runLocalTask(ctx, []string{"inclusive-terminology-commits"})
			}
			return committerms.Run(ctx, args, os.Stdin, os.Stdout, os.Stderr)
		}},
		{Name: "db", Usage: "db migrate | db prune [--dry-run]", Run: func(ctx context.Context, args []string) int {
			if len(args) == 1 && args[0] == "migrate" {
				return reportError(migrate(ctx))
			}
			if len(args) >= 1 && args[0] == "prune" {
				return reportError(runDBPrune(ctx, args[1:], os.Stdout))
			}
			return usageError("usage: ra8-ci db migrate | ra8-ci db prune [--dry-run]")
		}},
		{Name: "telemetry", Usage: "telemetry <emit|ingest|delta>", Run: func(ctx context.Context, args []string) int {
			return telemetryCommand(ctx, args)
		}},
		{Name: "report", Usage: "report slow", Run: func(ctx context.Context, args []string) int {
			return reportError(report(ctx, args))
		}},
		{Name: "run", Usage: runUsage(), Run: func(ctx context.Context, args []string) int {
			return reportError(runCommand(ctx, args))
		}},
		{Name: "bisect", Usage: "bisect --repo OWNER/REPO --good REV --bad REV --task TASK [--target vm|hil] [--board-id ID]", Run: func(ctx context.Context, args []string) int {
			return reportError(bisectCommand(ctx, args, os.Stdout))
		}},
		{Name: "nightly", Usage: nightlyUsage(), Run: func(ctx context.Context, args []string) int {
			return reportError(nightlyCommand(ctx, args, os.Stdout))
		}},
		{Name: "pin-bot", Usage: "pin-bot <check-diamond|wave1|wave2|mint-token|parity-dispatch>", Run: func(ctx context.Context, args []string) int {
			return reportError(pinBotCommand(ctx, args))
		}},
	}
}

// topLevelCommandNamed finds the command typed as name.
func topLevelCommandNamed(name string) (topLevelCommand, bool) {
	for _, command := range topLevelCommands() {
		if command.Name == name {
			return command, true
		}
	}
	return topLevelCommand{}, false
}

// runCheckoutGate runs a gate that reads the checkout, or, when the gate is
// given no arguments of its own, the catalog task of the same name.
func runCheckoutGate(ctx context.Context, name string, args []string, gate func(context.Context, string, []string, io.Writer, io.Writer) int) int {
	if len(args) == 0 {
		return runLocalTask(ctx, []string{name})
	}
	root, err := findCheckoutRoot()
	if err != nil {
		return reportError(err)
	}
	return gate(ctx, root, args, os.Stdout, os.Stderr)
}

// reportError states an error the way ra8-ci states every error, and answers
// with the exit status that goes with it.
func reportError(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintln(os.Stderr, "ra8-ci:", err)
	return 1
}

func run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usageLine())
		return 2
	}
	switch args[0] {
	case "--version", "-version", "-v":
		return versionCommand(args[1:], os.Stdout, os.Stderr)
	case "--help", "-help", "-h":
		fmt.Fprintln(os.Stdout, usageLine())
		return 0
	}
	if command, ok := topLevelCommandNamed(args[0]); ok {
		return command.Run(ctx, args[1:])
	}
	return runLocalTask(ctx, args)
}

func loadLocalCatalog() (*catalog.Catalog, error) {
	_, configured, err := catalog.LoadExternal()
	if err != nil || configured != nil {
		return configured, err
	}
	root, rootErr := findCheckoutRoot()
	if rootErr == nil {
		_, _, discovered, discErr := catalog.DiscoverLocal(root)
		return discovered, discErr
	}
	return catalog.Load()
}

func runLocalTask(ctx context.Context, args []string) int {
	cat, err := loadLocalCatalog()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci:", err)
		return 1
	}
	task, ok := cat.Task(args[0])
	if !ok {
		return usageError("unknown task " + args[0])
	}
	values, err := taskArgumentValues(task, args[1:])
	if err != nil {
		return usageError(err.Error())
	}
	bound, err := task.BindArguments(values)
	if err != nil {
		return usageError(err.Error())
	}
	if !task.IsSafeLocal() {
		return usageError("task requires server dispatch")
	}
	root, err := findCheckoutRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci:", err)
		return 1
	}
	stateDirectory, err := spool.DefaultDirectory()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci:", err)
		return 1
	}
	localSpool, err := spool.Open(stateDirectory)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci:", err)
		return 1
	}
	metadata := spool.Metadata{Tier: task.Tier, Scope: task.Scope,
		DeadlineSeconds: task.DeadlineSeconds, Args: append([]string(nil), bound...)}
	metadata.Source, err = localSourceIdentity(ctx, root)
	var started spool.Entry
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci: source identity unavailable; local result will remain unverified:", err)
		started, err = localSpool.Begin(task.Name, cat.Digest())
	} else {
		started, err = localSpool.BeginWithMetadata(task.Name, cat.Digest(), metadata)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci:", err)
		return 1
	}
	result, err := executor.RunWithCatalog(ctx, root, cat, task, values, os.Stdout, os.Stderr)
	finished, recordErr := localSpool.Finish(started, result, err)
	if recordErr != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci: unable to persist local result:", recordErr)
		return 1
	}
	fmt.Fprintln(os.Stderr, "ra8-ci: local run", finished.ID, "unsynced")
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci:", err)
		return 1
	}
	if result.TimedOut {
		fmt.Fprintln(os.Stderr, "ra8-ci: task deadline exceeded")
		return 124
	}
	if result.Cancelled {
		fmt.Fprintln(os.Stderr, "ra8-ci: task cancelled")
		return 130
	}
	return result.ExitCode
}

func configuredRepository() (string, error) {
	repository := envnames.Get("REPOSITORY")
	if repository == "" {
		repository = os.Getenv("GITHUB_REPOSITORY")
	}
	if repository == "" {
		return "", errors.New("set RA8_CI_REPOSITORY or GITHUB_REPOSITORY to owner/repository")
	}
	return repository, nil
}

func configuredRepositoryForRoot(ctx context.Context, root string) (string, error) {
	if repository, err := configuredRepository(); err == nil {
		return repository, nil
	}
	if strings.TrimSpace(root) != "" {
		cmd := exec.CommandContext(ctx, "git", "-C", root, "remote", "get-url", "origin")
		if out, err := cmd.Output(); err == nil {
			if slug, ok := parseGitRepositorySlug(strings.TrimSpace(string(out))); ok {
				return slug, nil
			}
		}
	}
	return configuredRepository()
}

func parseGitRepositorySlug(remoteURL string) (string, bool) {
	trimmed := strings.TrimSpace(remoteURL)
	if trimmed == "" {
		return "", false
	}
	trimmed = strings.TrimSuffix(trimmed, ".git")
	trimmed = strings.TrimSuffix(trimmed, "/")
	var pathPart string
	switch {
	case strings.Contains(trimmed, "://"):
		idx := strings.Index(trimmed, "://")
		rest := trimmed[idx+3:]
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			return "", false
		}
		pathPart = rest[slash+1:]
	case strings.Contains(trimmed, ":"):
		colon := strings.LastIndexByte(trimmed, ':')
		pathPart = trimmed[colon+1:]
	default:
		return "", false
	}
	parts := strings.Split(pathPart, "/")
	if len(parts) < 2 {
		return "", false
	}
	owner, repo := parts[len(parts)-2], parts[len(parts)-1]
	if !validRepoSegment(owner) || !validRepoSegment(repo) {
		return "", false
	}
	return owner + "/" + repo, true
}

func validRepoSegment(segment string) bool {
	if segment == "" || segment == "." || segment == ".." {
		return false
	}
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func localSourceIdentity(ctx context.Context, root string) (spool.SourceIdentity, error) {
	repository, err := configuredRepositoryForRoot(ctx, root)
	if err != nil {
		return spool.SourceIdentity{}, err
	}
	command := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--verify", "HEAD")
	output, err := command.Output()
	if err != nil {
		return spool.SourceIdentity{}, fmt.Errorf("read local commit: %w", err)
	}
	identity := spool.SourceIdentity{Repository: repository,
		CommitSHA: strings.TrimSpace(string(output)), Verification: "unverified"}
	branchCommand := exec.CommandContext(ctx, "git", "-C", root, "symbolic-ref", "--short", "-q", "HEAD")
	if branch, branchErr := branchCommand.Output(); branchErr == nil {
		identity.Branch = strings.TrimSpace(string(branch))
	}
	snapshotContext, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	if snapshot, snapshotErr := source.Snapshot(snapshotContext, root); snapshotErr == nil &&
		snapshot.RootCommit == identity.CommitSHA {
		identity.SnapshotSHA256 = snapshot.Digest
		identity.Verification = "verified"
	}
	return identity, nil
}

func migrate(ctx context.Context) error {
	dsn := envnames.Get("MIGRATION_DATABASE_URL")
	if dsn == "" {
		return errors.New("RA8_CI_MIGRATION_DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	return migrations.Apply(ctx, pool)
}

func report(ctx context.Context, args []string) error {
	if len(args) > 0 && isHelpArg(args[0]) {
		fmt.Fprintln(os.Stderr, "usage: ra8-ci report slow [--window 168h] [--limit 25]")
		return nil
	}
	if len(args) == 0 || args[0] != "slow" {
		return errors.New("usage: ra8-ci report slow [--window 168h] [--limit 25]")
	}
	flags := flag.NewFlagSet("report slow", flag.ContinueOnError)
	windowText := flags.String("window", "168h", "report window")
	limit := flags.Int("limit", 25, "maximum rows")
	if helped, err := parseFlagSet(flags, args[1:], os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if flags.NArg() != 0 {
		return errors.New("report slow accepts no positional arguments")
	}
	window, err := time.ParseDuration(*windowText)
	if err != nil || window <= 0 || window > 365*24*time.Hour {
		return errors.New("report window must be a positive duration no longer than one year")
	}
	if *limit < 1 || *limit > 500 {
		return errors.New("report limit must be between 1 and 500")
	}
	repository, err := configuredRepository()
	if err != nil {
		return err
	}
	rows, err := fetchSlowReport(ctx, repository, window, *limit)
	if err != nil {
		return err
	}

	return json.NewEncoder(os.Stdout).Encode(rows)
}

func usageError(message string) int {
	fmt.Fprintln(os.Stderr, "ra8-ci:", message)
	return 2
}
