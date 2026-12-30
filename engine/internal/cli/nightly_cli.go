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
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/fuzz"
	"github.com/bsikar/ra8-ci/engine/internal/hilsoak"
	"github.com/bsikar/ra8-ci/engine/internal/runclient"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

var validSoakBoardIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type nightlySubcommand struct {
	Name  string
	Usage string
	Run   func(ctx context.Context, args []string, out io.Writer) error
}

func nightlySubcommands() []nightlySubcommand {
	return []nightlySubcommand{
		{Name: "fuzz", Usage: "fuzz [--firmware-dir DIR] [--emulator-dir DIR] [--repo OWNER/REPO] [--project KEY] [--corpus-root DIR] [--duration DURATION] [--dry-run] [--json]", Run: nightlyFuzzCommand},
		{Name: "triage", Usage: "triage --target NAME --kind firmware-zig|emulator --repo OWNER/REPO --log FILE [--reproducer FILE] [--trace FILE] [--project KEY] [--assignee LOGIN] [--dry-run] [--json]", Run: nightlyTriageCommand},
		{Name: "soak", Usage: "soak [--boards ID[,ID...]] [--task-prefix PREFIX] [--duration DURATION] [--lease-window DURATION] [--dry-run] [--json]", Run: nightlySoakCommand},
		{Name: "route-check", Usage: "route-check [--provider azure|gcp] [--overflow-providers LIST] [--daily-spend USD] [--daily-cap USD] [--threshold PCT] [--proxmox-slots N] [--hyperv-slots N] [--gcp-slots N] [--container-slots N]", Run: nightlyRouteCheckCommand},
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
	if isHelpArg(args[0]) {
		helpOut := out
		if helpOut == nil {
			helpOut = os.Stderr
		}
		fmt.Fprintln(helpOut, nightlyUsageError().Error())
		return nil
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
	fwDir := flags.String("firmware-dir", "", "path to firmware checkout for zig build test --fuzz")
	emuDir := flags.String("emulator-dir", "", "path to emulator checkout for ra8_emulator fuzz")
	emuBin := flags.String("emulator-bin", "ra8_emulator", "ra8_emulator binary path")
	repoOverride := flags.String("repo", "", "override repository slug (owner/repo) for fuzz targets")
	fwRepoFlag := flags.String("firmware-repo", "", "override repository slug for firmware fuzz target")
	emuRepoFlag := flags.String("emulator-repo", "", "override repository slug for emulator fuzz target")
	corpusRoot := flags.String("corpus-root", "/var/lib/ra8-ci/fuzz-corpus", "persistent corpus root directory")
	duration := flags.Duration("duration", 30*time.Minute, "fuzz duration per target")
	commitSHA := flags.String("commit", "", "commit SHA under test")
	runID := flags.String("run-id", "", "nightly run identifier")
	ytURL := flags.String("youtrack-url", os.Getenv("RA8_CI_YOUTRACK_URL"), "YouTrack base URL for automated crash filing")
	defaultYTProject := envOrDefault("YOUTRACK_PROJECT", "RA8EMU")
	var ytProject string
	flags.StringVar(&ytProject, "youtrack-project", defaultYTProject, "YouTrack project shortName")
	flags.StringVar(&ytProject, "project", defaultYTProject, "YouTrack project shortName (alias for --youtrack-project)")
	ytTokenEnv := flags.String("youtrack-token-env", "YOUTRACK_TOKEN", "env var holding YouTrack token")
	dryRun := flags.Bool("dry-run", false, "print planned fuzz targets and corpus commands without running")
	jsonOut := flags.Bool("json", false, "output JSON report")
	if helped, err := parseFlagSet(flags, args, out); err != nil {
		return err
	} else if helped {
		return nil
	}
	resolveFuzzRepo := func(specific, envKey, fallback string) string {
		if v := strings.TrimSpace(specific); v != "" {
			return v
		}
		if v := strings.TrimSpace(*repoOverride); v != "" {
			return v
		}
		if v := strings.TrimSpace(envnames.Get(envKey)); v != "" {
			return v
		}
		return fallback
	}
	var targets []fuzz.TargetSpec
	if strings.TrimSpace(*fwDir) != "" {
		targets = append(targets, fuzz.TargetSpec{
			Name:     "firmware-zig-fuzz",
			Kind:     fuzz.TargetFirmwareZig,
			Repo:     resolveFuzzRepo(*fwRepoFlag, "FIRMWARE_REPO", "bsikar/ra8-firmware"),
			WorkDir:  strings.TrimSpace(*fwDir),
			Duration: *duration,
		})
	}
	if strings.TrimSpace(*emuDir) != "" {
		targets = append(targets, fuzz.TargetSpec{
			Name:       "ra8-emulator-fuzz",
			Kind:       fuzz.TargetEmulator,
			Repo:       resolveFuzzRepo(*emuRepoFlag, "EMULATOR_REPO", "bsikar/ra8-emulator"),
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
			"dry_run":          true,
			"corpus_root":      *corpusRoot,
			"youtrack_project": strings.TrimSpace(ytProject),
			"targets":          targets,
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
			Project: strings.TrimSpace(ytProject),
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
	targetName := flags.String("target", "", "fuzz target name")
	kind := flags.String("kind", string(fuzz.TargetEmulator), "target kind: firmware-zig or emulator")
	repo := flags.String("repo", "", "repository slug (owner/repo)")
	commitSHA := flags.String("commit", "", "commit SHA")
	runID := flags.String("run-id", "", "run ID")
	logPath := flags.String("log", "", "path to crash log file")
	reproPath := flags.String("reproducer", "", "path to minimized reproducer file")
	tracePath := flags.String("trace", "", "path to .ra8trace file")
	ytURL := flags.String("youtrack-url", os.Getenv("RA8_CI_YOUTRACK_URL"), "YouTrack base URL")
	project := flags.String("project", envOrDefault("YOUTRACK_PROJECT", "RA8EMU"), "YouTrack project shortName")
	assignee := flags.String("assignee", strings.TrimSpace(envnames.Get("YOUTRACK_ASSIGNEE")), "optional YouTrack assignee login")
	tokenEnv := flags.String("token-env", "YOUTRACK_TOKEN", "env var holding YouTrack token")
	dryRun := flags.Bool("dry-run", false, "triage without calling YouTrack API")
	jsonOut := flags.Bool("json", false, "output JSON result")
	if helped, err := parseFlagSet(flags, args, out); err != nil {
		return err
	} else if helped {
		return nil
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
	boardsCSV := flags.String("boards", envOrDefault("SOAK_BOARDS", "ek-ra8d2,fpb-ra8e1,fpb-ra4t1"), "comma-separated board IDs (optionally board_id:task_name)")
	taskPrefix := flags.String("task-prefix", "hil-", "default catalog task name prefix for custom board IDs")
	duration := flags.Duration("duration", 2*time.Hour, "soak duration per board")
	leaseWindow := flags.Duration("lease-window", 2*time.Hour, "board lease window per take/extend")
	dryRun := flags.Bool("dry-run", false, "output soak plan without leasing boards")
	jsonOut := flags.Bool("json", false, "output JSON plan")
	if helped, err := parseFlagSet(flags, args, out); err != nil {
		return err
	} else if helped {
		return nil
	}

	defaults := map[string]hilsoak.BoardSpec{}
	for _, b := range hilsoak.DefaultNightlyBoards() {
		defaults[b.BoardID] = b
	}
	var selected []hilsoak.BoardSpec
	for _, raw := range strings.Split(*boardsCSV, ",") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		id, explicitTask, hasTask := strings.Cut(entry, ":")
		id = strings.TrimSpace(id)
		explicitTask = strings.TrimSpace(explicitTask)
		if !validSoakBoardIDPattern.MatchString(id) || strings.Contains(id, "..") {
			return fmt.Errorf("invalid nightly soak board ID %q", id)
		}
		if hasTask && (!validSoakBoardIDPattern.MatchString(explicitTask) || strings.Contains(explicitTask, "..")) {
			return fmt.Errorf("invalid nightly soak task name %q for board %q", explicitTask, id)
		}
		spec, ok := defaults[id]
		if !ok {
			prefix := strings.TrimSpace(*taskPrefix)
			taskName := prefix + id
			if explicitTask != "" {
				taskName = explicitTask
			}
			spec = hilsoak.BoardSpec{
				BoardID:    id,
				BoardModel: strings.ToUpper(id),
				TaskName:   taskName,
			}
		} else if explicitTask != "" {
			spec.TaskName = explicitTask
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
	provider := flags.String("provider", "azure", "primary cloud provider")
	overflowProvidersCSV := flags.String("overflow-providers", "proxmox,hyperv", "comma-separated overflow providers in priority order (e.g. proxmox,hyperv,gcp,container)")
	dailySpend := flags.Float64("daily-spend", 0, "rolling 24h cloud spend USD")
	dailyCap := flags.Float64("daily-cap", 25.0, "daily cloud spend cap USD")
	monthlySpend := flags.Float64("monthly-spend", 0, "rolling 30d cloud spend USD")
	monthlyCap := flags.Float64("monthly-cap", 180.0, "monthly cloud spend cap USD")
	threshold := flags.Float64("threshold", defaultNightlyCloudBudgetThresholdPercent, "daily cloud budget reroute threshold percentage")
	primarySlots := flags.Int("primary-slots", 4, "available primary cloud slots")
	proxmoxSlots := flags.Int("proxmox-slots", 4, "available Proxmox overflow slots")
	hypervSlots := flags.Int("hyperv-slots", 2, "available Hyper-V overflow slots")
	gcpSlots := flags.Int("gcp-slots", 0, "available GCP overflow slots")
	containerSlots := flags.Int("container-slots", 0, "available container overflow slots")
	overflowSlotsCSV := flags.String("overflow-slots", "", "optional comma-separated provider=N slot overrides (e.g. gcp=4,container=2)")
	if helped, err := parseFlagSet(flags, args, out); err != nil {
		return err
	} else if helped {
		return nil
	}

	var overflowProviders []string
	for _, raw := range strings.Split(*overflowProvidersCSV, ",") {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p != "" {
			overflowProviders = append(overflowProviders, p)
		}
	}
	if len(overflowProviders) == 0 {
		overflowProviders = []string{"proxmox", "hyperv"}
	}

	slots := map[string]int{
		"proxmox":   *proxmoxSlots,
		"hyperv":    *hypervSlots,
		"gcp":       *gcpSlots,
		"container": *containerSlots,
	}
	if strings.TrimSpace(*overflowSlotsCSV) != "" {
		for _, entry := range strings.Split(*overflowSlotsCSV, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			k, v, ok := strings.Cut(entry, "=")
			k = strings.ToLower(strings.TrimSpace(k))
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if !ok || k == "" || err != nil || n < 0 {
				return fmt.Errorf("invalid --overflow-slots entry %q (expected provider=N with N>=0)", entry)
			}
			slots[k] = n
		}
	}

	dec := evaluateNightlyBudgetRouting(nightlyRoutingInput{
		PrimaryProvider:        strings.TrimSpace(*provider),
		OverflowProviders:      overflowProviders,
		ThresholdPercent:       *threshold,
		SpendSummary:           store.CloudSpendSummary{Spend24hUSD: *dailySpend, Spend30dUSD: *monthlySpend},
		DailySpendCapUSD:       *dailyCap,
		MonthlySpendCapUSD:     *monthlyCap,
		PrimaryAvailableSlots:  *primarySlots,
		OverflowAvailableSlots: slots,
	})
	return writeJSON(out, dec)
}
