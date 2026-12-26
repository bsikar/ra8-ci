// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/fuzz"
	"github.com/bsikar/ra8-ci/engine/internal/hilsoak"
	"github.com/bsikar/ra8-ci/engine/internal/runclient"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type nightlySubcommand struct {
	Name  string
	Usage string
	Run   func(ctx context.Context, args []string, out io.Writer) error
}

func nightlySubcommands() []nightlySubcommand {
	return []nightlySubcommand{
		{Name: "fuzz", Usage: "fuzz [--firmware-dir DIR] [--emulator-dir DIR] [--corpus-root DIR] [--duration DURATION] [--dry-run] [--json]", Run: nightlyFuzzCommand},
		{Name: "triage", Usage: "triage --target NAME --kind firmware-zig|emulator --repo OWNER/REPO --log FILE [--reproducer FILE] [--trace FILE] [--project KEY] [--dry-run] [--json]", Run: nightlyTriageCommand},
		{Name: "soak", Usage: "soak [--boards ek-ra8d2,fpb-ra8e1,fpb-ra4t1] [--duration DURATION] [--lease-window DURATION] [--dry-run] [--json]", Run: nightlySoakCommand},
		{Name: "route-check", Usage: "route-check [--provider azure|gcp] [--daily-spend USD] [--daily-cap USD] [--threshold PCT] [--proxmox-slots N] [--hyperv-slots N]", Run: nightlyRouteCheckCommand},
	}
}

func nightlyUsage() string {
	subs := nightlySubcommands()
	names := make([]string, 0, len(subs))
	for _, s := range subs {
		names = append(names, s.Name)
	}
	return "nightly " + strings.Join(names, "|")
}

func nightlyUsageError() error {
	subs := nightlySubcommands()
	stated := make([]string, 0, len(subs))
	for _, s := range subs {
		stated = append(stated, s.Usage)
	}
	return errors.New("usage: ra8-ci nightly " + strings.Join(stated, " | nightly "))
}

func nightlyCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return nightlyUsageError()
	}
	for _, sub := range nightlySubcommands() {
		if sub.Name == args[0] {
			return sub.Run(ctx, args[1:], out)
		}
	}
	return nightlyUsageError()
}

func nightlyFuzzCommand(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("nightly fuzz", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	fwDir := flags.String("firmware-dir", "", "path to ra8-firmware checkout for zig build test --fuzz")
	emuDir := flags.String("emulator-dir", "", "path to ra8-emulator checkout for ra8_emulator fuzz")
	emuBin := flags.String("emulator-bin", "ra8_emulator", "ra8_emulator binary path")
	corpusRoot := flags.String("corpus-root", "/var/lib/ra8-ci/fuzz-corpus", "persistent corpus root directory")
	duration := flags.Duration("duration", 30*time.Minute, "fuzz duration per target")
	commitSHA := flags.String("commit", "", "commit SHA under test")
	runID := flags.String("run-id", "", "nightly run identifier")
	ytURL := flags.String("youtrack-url", os.Getenv("RA8_CI_YOUTRACK_URL"), "YouTrack base URL for automated crash filing")
	ytProject := flags.String("youtrack-project", "RA8EMU", "YouTrack project shortName")
	ytTokenEnv := flags.String("youtrack-token-env", "YOUTRACK_TOKEN", "env var holding YouTrack token")
	dryRun := flags.Bool("dry-run", false, "print planned fuzz targets and corpus commands without running")
	jsonOut := flags.Bool("json", false, "output JSON report")
	if err := flags.Parse(args); err != nil {
		return err
	}
	var targets []fuzz.TargetSpec
	if strings.TrimSpace(*fwDir) != "" {
		targets = append(targets, fuzz.TargetSpec{
			Name:     "firmware-zig-fuzz",
			Kind:     fuzz.TargetFirmwareZig,
			Repo:     "bsikar/ra8-firmware",
			WorkDir:  strings.TrimSpace(*fwDir),
			Duration: *duration,
		})
	}
	if strings.TrimSpace(*emuDir) != "" {
		targets = append(targets, fuzz.TargetSpec{
			Name:       "ra8-emulator-fuzz",
			Kind:       fuzz.TargetEmulator,
			Repo:       "bsikar/ra8-emulator",
			WorkDir:    strings.TrimSpace(*emuDir),
			BinaryPath: strings.TrimSpace(*emuBin),
			Duration:   *duration,
		})
	}
	if len(targets) == 0 {
		return errors.New("nightly fuzz requires at least one of --firmware-dir or --emulator-dir")
	}
	if *dryRun {
		return writeJSON(out, map[string]any{
			"dry_run":     true,
			"corpus_root": *corpusRoot,
			"targets":     targets,
		})
	}

	corpusStore, err := fuzz.NewLocalCorpusStore(*corpusRoot)
	if err != nil {
		return err
	}
	runner := &fuzz.Runner{Corpus: corpusStore}
	reports, err := runner.Run(ctx, fuzz.RunConfig{
		Targets:   targets,
		CommitSHA: strings.TrimSpace(*commitSHA),
		RunID:     strings.TrimSpace(*runID),
	})
	if err != nil {
		return err
	}

	var filings []fuzz.FilingResult
	if strings.TrimSpace(*ytURL) != "" {
		ytClient, err := fuzz.NewYouTrackClient(fuzz.YouTrackConfig{
			BaseURL: strings.TrimSpace(*ytURL),
			Token:   strings.TrimSpace(os.Getenv(strings.TrimSpace(*ytTokenEnv))),
			Project: strings.TrimSpace(*ytProject),
		})
		if err != nil {
			return err
		}
		for _, rep := range reports {
			if rep.Crash == nil {
				continue
			}
			fRes, fErr := ytClient.FileOrUpdateCrash(ctx, *rep.Crash)
			if fErr != nil {
				return fErr
			}
			filings = append(filings, fRes)
		}
	}

	if *jsonOut {
		return writeJSON(out, map[string]any{"reports": reports, "filings": filings})
	}
	for _, rep := range reports {
		status := "pass"
		if rep.Crash != nil {
			status = "crash:" + rep.Crash.Signature
		}
		if _, err := fmt.Fprintf(out, "target=%s pulled=%d pushed=%d status=%s\n",
			rep.TargetName, rep.PullStats.PulledFiles, rep.PushStats.PushedFiles, status); err != nil {
			return err
		}
	}
	return nil
}

func nightlyTriageCommand(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("nightly triage", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	targetName := flags.String("target", "", "fuzz target name")
	kind := flags.String("kind", string(fuzz.TargetEmulator), "target kind: firmware-zig or emulator")
	repo := flags.String("repo", "", "repository slug (owner/repo)")
	commitSHA := flags.String("commit", "", "commit SHA")
	runID := flags.String("run-id", "", "run ID")
	logPath := flags.String("log", "", "path to crash log file")
	reproPath := flags.String("reproducer", "", "path to minimized reproducer file")
	tracePath := flags.String("trace", "", "path to .ra8trace file")
	ytURL := flags.String("youtrack-url", os.Getenv("RA8_CI_YOUTRACK_URL"), "YouTrack base URL")
	project := flags.String("project", "RA8EMU", "YouTrack project shortName")
	assignee := flags.String("assignee", "bsikar", "YouTrack assignee login")
	tokenEnv := flags.String("token-env", "YOUTRACK_TOKEN", "env var holding YouTrack token")
	dryRun := flags.Bool("dry-run", false, "triage without calling YouTrack API")
	jsonOut := flags.Bool("json", false, "output JSON result")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*targetName) == "" || strings.TrimSpace(*logPath) == "" {
		return errors.New("nightly triage requires --target and --log")
	}
	logBytes, err := os.ReadFile(strings.TrimSpace(*logPath))
	if err != nil {
		return fmt.Errorf("read crash log: %w", err)
	}
	crash, ok, err := fuzz.ParseCrash(
		strings.TrimSpace(*targetName),
		fuzz.TargetKind(strings.TrimSpace(*kind)),
		strings.TrimSpace(*repo),
		strings.TrimSpace(*commitSHA),
		strings.TrimSpace(*runID),
		1,
		string(logBytes),
		strings.TrimSpace(*reproPath),
		strings.TrimSpace(*tracePath),
	)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("no crash indicators found in log")
	}
	baseURL := strings.TrimSpace(*ytURL)
	if baseURL == "" && *dryRun {
		baseURL = "https://youtrack.example.com"
	}
	ytClient, err := fuzz.NewYouTrackClient(fuzz.YouTrackConfig{
		BaseURL:  baseURL,
		Token:    strings.TrimSpace(os.Getenv(strings.TrimSpace(*tokenEnv))),
		Project:  strings.TrimSpace(*project),
		Assignee: strings.TrimSpace(*assignee),
		DryRun:   *dryRun,
	})
	if err != nil {
		return err
	}
	res, err := ytClient.FileOrUpdateCrash(ctx, crash)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(out, map[string]any{"crash": crash, "filing": res})
	}
	_, err = fmt.Fprintf(out, "action=%s signature=%s issue=%s attachments=%v\n",
		res.Action, res.Signature, res.IssueID, res.Attachments)
	return err
}

func nightlySoakCommand(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("nightly soak", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	boardsCSV := flags.String("boards", "ek-ra8d2,fpb-ra8e1,fpb-ra4t1", "comma-separated board IDs")
	duration := flags.Duration("duration", 2*time.Hour, "soak duration per board")
	leaseWindow := flags.Duration("lease-window", 2*time.Hour, "board lease window per take/extend")
	dryRun := flags.Bool("dry-run", false, "output soak plan without leasing boards")
	jsonOut := flags.Bool("json", false, "output JSON plan")
	if err := flags.Parse(args); err != nil {
		return err
	}

	defaults := map[string]hilsoak.BoardSpec{}
	for _, b := range hilsoak.DefaultNightlyBoards() {
		defaults[b.BoardID] = b
	}
	var selected []hilsoak.BoardSpec
	for _, raw := range strings.Split(*boardsCSV, ",") {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		spec, ok := defaults[id]
		if !ok {
			return fmt.Errorf("unknown nightly soak board %q (supported: ek-ra8d2, fpb-ra8e1, fpb-ra4t1)", id)
		}
		spec.SoakDuration = *duration
		selected = append(selected, spec)
	}
	if len(selected) == 0 {
		return errors.New("nightly soak requires at least one board")
	}

	if *dryRun {
		if *jsonOut {
			return writeJSON(out, map[string]any{
				"dry_run":      true,
				"lease_window": leaseWindow.String(),
				"boards":       selected,
			})
		}
		_, err := fmt.Fprintf(out, "dry-run soak boards=%d lease_window=%s per_board_duration=%s\n",
			len(selected), leaseWindow.String(), duration.String())
		return err
	}

	client, err := newBoardClient()
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	producer, err := resolveNeutralProducer(envnames.GetVariable)
	if err != nil {
		return err
	}
	runClient, err := newRunClient()
	if err != nil {
		return err
	}
	defer runClient.Close()
	cat, err := loadLocalCatalog()
	if err != nil {
		return err
	}
	repo, err := configuredRepository()
	if err != nil {
		return err
	}

	orch := &hilsoak.Orchestrator{
		Leaser: &hilsoak.ClientBoardLeaser{Client: client, Producer: producer},
		Runner: &hilSoakRunClientRunner{runClient: runClient, catalog: cat, repository: repo},
	}
	summary, err := orch.Run(ctx, hilsoak.Config{
		Boards:      selected,
		LeaseWindow: *leaseWindow,
	})
	if err != nil {
		return err
	}
	return writeJSON(out, summary)
}

type hilSoakRunClientRunner struct {
	runClient  *runclient.Client
	catalog    *catalog.Catalog
	repository string
}

func (r *hilSoakRunClientRunner) RunIteration(ctx context.Context, spec hilsoak.BoardSpec, iteration int) (hilsoak.IterationResult, error) {
	started := time.Now()
	key := fmt.Sprintf("soak-%s-%d-%d", spec.BoardID, started.UTC().Unix(), iteration)
	receipt, err := r.runClient.Submit(ctx, key, runclient.SubmitRequest{
		Trigger: "nightly-hil-soak",
		Source: runclient.Source{
			Repository: r.repository,
		},
		CatalogDigest: r.catalog.Digest(),
		Tasks: []runclient.Task{{
			Key:           "task-001",
			Name:          spec.TaskName,
			Args:          []string{},
			Values:        map[string]string{},
			DependsOnKeys: []string{},
		}},
	})
	if err != nil {
		return hilsoak.IterationResult{Iteration: iteration, Duration: time.Since(started)}, err
	}
	for {
		run, getErr := r.runClient.Get(ctx, receipt.ID)
		if getErr != nil {
			return hilsoak.IterationResult{Iteration: iteration, Duration: time.Since(started)}, getErr
		}
		if run.State == "terminal" {
			passed := strings.EqualFold(run.ExecutionResult, "passed") || strings.EqualFold(run.ExecutionResult, "succeeded")
			return hilsoak.IterationResult{
				Iteration: iteration,
				Passed:    passed,
				Duration:  time.Since(started),
				Log:       fmt.Sprintf("run_id=%s execution_result=%s", run.ID, run.ExecutionResult),
			}, nil
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return hilsoak.IterationResult{Iteration: iteration, Duration: time.Since(started)}, ctx.Err()
		case <-timer.C:
		}
	}
}

func nightlyRouteCheckCommand(_ context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("nightly route-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	provider := flags.String("provider", "azure", "primary cloud provider")
	dailySpend := flags.Float64("daily-spend", 0, "rolling 24h cloud spend USD")
	dailyCap := flags.Float64("daily-cap", 25.0, "daily cloud spend cap USD")
	monthlySpend := flags.Float64("monthly-spend", 0, "rolling 30d cloud spend USD")
	monthlyCap := flags.Float64("monthly-cap", 180.0, "monthly cloud spend cap USD")
	threshold := flags.Float64("threshold", defaultNightlyCloudBudgetThresholdPercent, "daily cloud budget reroute threshold percentage")
	primarySlots := flags.Int("primary-slots", 4, "available primary cloud slots")
	proxmoxSlots := flags.Int("proxmox-slots", 4, "available Proxmox overflow slots")
	hypervSlots := flags.Int("hyperv-slots", 2, "available Hyper-V overflow slots")
	if err := flags.Parse(args); err != nil {
		return err
	}

	dec := evaluateNightlyBudgetRouting(nightlyRoutingInput{
		PrimaryProvider:       strings.TrimSpace(*provider),
		OverflowProviders:     []string{"proxmox", "hyperv"},
		ThresholdPercent:      *threshold,
		SpendSummary:          store.CloudSpendSummary{Spend24hUSD: *dailySpend, Spend30dUSD: *monthlySpend},
		DailySpendCapUSD:      *dailyCap,
		MonthlySpendCapUSD:    *monthlyCap,
		PrimaryAvailableSlots: *primarySlots,
		OverflowAvailableSlots: map[string]int{
			"proxmox": *proxmoxSlots,
			"hyperv":  *hypervSlots,
		},
	})
	return writeJSON(out, dec)
}
