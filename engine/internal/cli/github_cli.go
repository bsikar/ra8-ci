// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/github"
)

// githubSubcommand is one thing `ra8ci github` does, named the way it is
// typed and paired with what it runs.
type githubSubcommand struct {
	Name string
	Run  func(ctx context.Context, args []string, in io.Reader, out io.Writer) error
}

func noArgGithubSubcommand(fn func(ctx context.Context, in io.Reader, out io.Writer) error) func(context.Context, []string, io.Reader, io.Writer) error {
	return func(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
		if len(args) != 0 {
			return errors.New(githubUsage())
		}
		return fn(ctx, in, out)
	}
}

// githubSubcommands is the whole of what `ra8ci github` dispatches, in the
// order the usage lines state them.
//
// It is one table rather than a switch beside three restatements of the same
// list. The restatements drifted: the front-door usage in run() named ten of
// these while the command dispatched fifteen, so the five newest were
// reachable only by knowing they were there. A table cannot drift, because
// the dispatch and every usage line are the same names.
//
// The order is the order the commands were built in, which is roughly the
// order an operator meets them: what reads a session, what reports the
// check-run configuration, what writes to GitHub, and then the merge gate and
// reconcile survey. It is deliberately not alphabetical, which would put gate
// ahead of check.
//
// Every entry takes the same three arguments even where it uses fewer. A
// signature per subcommand is what forced the switch, and the switch is what
// drifted.
func githubSubcommands() []githubSubcommand {
	return []githubSubcommand{
		{"ensure-scale-set", noArgGithubSubcommand(func(ctx context.Context, _ io.Reader, out io.Writer) error {
			return githubEnsureScaleSet(ctx, out)
		})},
		{"delete-scale-set", noArgGithubSubcommand(func(ctx context.Context, _ io.Reader, out io.Writer) error {
			return githubDeleteScaleSet(ctx, out)
		})},
		{"listen", noArgGithubSubcommand(func(ctx context.Context, _ io.Reader, out io.Writer) error {
			return githubListenController(ctx, out)
		})},
		{"budget-status", githubBudgetStatusCommand},
		{"check", noArgGithubSubcommand(func(ctx context.Context, _ io.Reader, _ io.Writer) error {
			return githubSessionCheck(ctx)
		})},
		{"reap-unclaimed", noArgGithubSubcommand(func(ctx context.Context, _ io.Reader, out io.Writer) error {
			return githubReapUnclaimed(ctx, out)
		})},
		{"reap-orphans", githubReapOrphansCommand},
		{"shadow", noArgGithubSubcommand(func(_ context.Context, _ io.Reader, out io.Writer) error {
			return githubShadowConfig(out)
		})},
		{"publish-check-run", noArgGithubSubcommand(githubPublishCheckRuns)},
		{"required-checks", noArgGithubSubcommand(func(_ context.Context, in io.Reader, out io.Writer) error {
			return githubRequiredChecks(in, out)
		})},
		{"gate", noArgGithubSubcommand(githubGate)},
		{"reconcile", noArgGithubSubcommand(githubReconcileCheckRuns)},
		{"reconcile-page", noArgGithubSubcommand(func(_ context.Context, in io.Reader, out io.Writer) error {
			return githubReconcilePage(in, out)
		})},
		{"comment-pr", githubCommentPRCommand},
	}
}

// githubUsage states what `ra8ci github` takes, from the table itself.
func githubUsage() string {
	subcommands := githubSubcommands()
	named := make([]string, 0, len(subcommands))
	for _, subcommand := range subcommands {
		named = append(named, subcommand.Name)
	}
	return "usage: ra8-ci github " + strings.Join(named, "|")
}

// githubCommand dispatches the GitHub subcommands. check, shadow,
// reconcile-page and required-checks change nothing on GitHub, and gate and
// reconcile only read it; publish-check-run is the one that writes, and it
// says so in its own documentation.
func githubCommand(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New(githubUsage())
	}
	for _, subcommand := range githubSubcommands() {
		if subcommand.Name == args[0] {
			return subcommand.Run(ctx, args[1:], os.Stdin, os.Stdout)
		}
	}
	return errors.New(githubUsage())
}

// githubShadowConfig reports the check-run configuration this process would
// publish with. It reads the environment and the catalog and speaks to nobody:
// the whole point of shadow mode is that the decision to move onto the merge
// gate is made from evidence, so the command that shows what is configured
// must not itself publish a run.
//
// The mode is taken from the environment only. A mode on the command line
// would be a second place to say it, and the one that matters is the mode the
// running process was deployed with.
func githubShadowConfig(out io.Writer) error {
	loaded, err := catalog.Load()
	if err != nil {
		return fmt.Errorf("load task catalog: %w", err)
	}
	names := loaded.Names()
	config, enabled, err := github.LoadCheckRunConfigFromEnv(names)
	if err != nil {
		return err
	}
	if !enabled {
		return fmt.Errorf("GitHub check-run publishing is not configured: set %s",
			github.EnvShadowCorrespondenceFile)
	}

	covered := config.Correspondence.Tasks()
	declared := make(map[string]bool, len(covered))
	pairs := make([]map[string]string, 0, len(covered))
	for _, task := range covered {
		job, found := config.Correspondence.Job(task)
		if !found {
			return fmt.Errorf("correspondence lists task %q without a job", task)
		}
		declared[task] = true
		pairs = append(pairs, map[string]string{"task": task, "actions_job": job})
	}

	// The uncovered tasks are named, not counted. A plane outcome the
	// correspondence does not cover is refused rather than dropped, so an
	// operator shipping a declaration that misses a task gets a refused
	// comparison, and the list of names is the only thing that says which.
	uncovered := make([]string, 0, len(names))
	for _, name := range names {
		if !declared[name] {
			uncovered = append(uncovered, name)
		}
	}
	sort.Strings(uncovered)

	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(map[string]any{
		"mode": config.Mode.String(),
		// A shadow run reports neutral whatever the task did, so it can
		// never hold a pull request. Saying so here keeps the answer to
		// "can this deployment block a merge" in the output rather than
		// in the reader's head.
		"may_block_merges": config.Mode == github.ModeAuthoritative,
		"catalog_digest":   loaded.Digest(),
		"catalog_tasks":    len(names),
		"covered_tasks":    len(covered),
		"correspondence":   pairs,
		"uncovered_tasks":  uncovered,
	})
}

// githubSessionCheck checks that the configured scale-set credentials can
// establish and cleanly close an official GitHub message session without
// consuming jobs.
func githubSessionCheck(ctx context.Context) error {
	config, enabled, err := github.LoadSessionConfigFromEnv()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("GitHub scale-set integration is not configured")
	}
	session, err := github.OpenSession(ctx, config)
	if err != nil {
		return err
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := session.Close(closeCtx); err != nil {
		return fmt.Errorf("close GitHub scale-set check session: %w", err)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"connected": true, "owner": config.Owner, "scale_set_id": config.ScaleSetID,
		"max_runners": config.MaxRunners,
	})
}
