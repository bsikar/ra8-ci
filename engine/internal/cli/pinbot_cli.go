// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/pinbot"
)

const pinBotUsage = "usage: ra8-ci pin-bot <check-diamond|wave1|wave2|wave3|mint-token|parity-dispatch> [flags]"

func pinBotCommand(ctx context.Context, args []string) error {
	return runPinBotCommand(ctx, args, os.Stdout, os.Stderr)
}

func runPinBotCommand(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(pinBotUsage)
	}
	if isHelpArg(args[0]) {
		fmt.Fprintln(stderr, pinBotUsage)
		return nil
	}
	switch args[0] {
	case "check-diamond":
		return pinBotCheckDiamond(ctx, args[1:], stdout, stderr)
	case "wave1":
		return pinBotWave1(ctx, args[1:], stdout, stderr)
	case "wave2":
		return pinBotWave2(ctx, args[1:], stdout, stderr)
	case "wave3":
		return pinBotWave3(ctx, args[1:], stdout, stderr)
	case "mint-token":
		return pinBotMintToken(ctx, args[1:], stdout, stderr)
	case "parity-dispatch":
		return pinBotParityDispatch(ctx, args[1:], stdout, stderr)
	default:
		return errors.New(pinBotUsage)
	}
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }

func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func pinBotEnv(suffix string) string {
	if v := strings.TrimSpace(os.Getenv("RA8_CI_PIN_BOT_" + suffix)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("RA8_PIN_BOT_" + suffix))
}

func pinBotDefaultBranch() string {
	if v := pinBotEnv("TARGET_BRANCH"); v != "" {
		return v
	}
	return pinbot.DefaultTargetBranch
}

func pinBotCheckDiamond(_ context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin-bot check-diamond", flag.ContinueOnError)
	fwPath := fs.String("firmware-zon", "", "Path to firmware build.zig.zon")
	emuPath := fs.String("emulator-zon", "", "Path to emulator build.zig.zon")
	harnessPath := fs.String("harness-zon", "", "Optional path to harness build.zig.zon")
	testsEILPath := fs.String("tests-eil-zon", "", "Optional path to tests/eil/build.zig.zon")
	allowLocal := fs.Bool("allow-local-path", false, "Allow local .path dependencies without .hash")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	var leafPaths multiStringFlag
	fs.Var(&leafPaths, "leaf-zon", "Optional Level-0 leaf build.zig.zon path (repeatable)")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if fs.NArg() != 0 {
		return errors.New("pin-bot check-diamond accepts no positional arguments")
	}
	if *fwPath == "" || *emuPath == "" {
		return errors.New("pin-bot check-diamond requires --firmware-zon and --emulator-zon")
	}
	fwMan, err := pinbot.ParseZonFile(*fwPath)
	if err != nil {
		return err
	}
	emuMan, err := pinbot.ParseZonFile(*emuPath)
	if err != nil {
		return err
	}
	input := pinbot.DiamondInput{
		Firmware:       fwMan,
		Emulator:       emuMan,
		AllowLocalPath: *allowLocal,
	}
	if *harnessPath != "" {
		hMan, err := pinbot.ParseZonFile(*harnessPath)
		if err != nil {
			return err
		}
		input.Harness = &hMan
	}
	if *testsEILPath != "" {
		tMan, err := pinbot.ParseZonFile(*testsEILPath)
		if err != nil {
			return err
		}
		input.TestsEIL = &tMan
	}
	for _, lp := range leafPaths {
		lMan, err := pinbot.ParseZonFile(lp)
		if err != nil {
			return err
		}
		input.Leaves = append(input.Leaves, lMan)
	}

	report := pinbot.CheckDiamondPins(input)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		for _, lc := range report.LeafChecks {
			status := "OK"
			if !lc.Match {
				status = "SKEW"
			}
			fmt.Fprintf(stdout, "[%s] %s firmware=%s emulator=%s\n", status, lc.Dependency, lc.FirmwareHash, lc.EmulatorHash)
		}
		for _, v := range report.Violations {
			fmt.Fprintf(stderr, "FAIL [%s] %s\n", v.Code, v.Message)
		}
	}
	if !report.OK {
		return fmt.Errorf("diamond coherence check failed with %d violation(s)", len(report.Violations))
	}
	return nil
}

func pinBotWave1(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin-bot wave1", flag.ContinueOnError)
	leafRepo := fs.String("leaf-repo", pinBotEnv("LEAF_REPO"), "Level-0 leaf repository slug (owner/repo)")
	tag := fs.String("tag", "", "Release semver tag (vX.Y.Z)")
	emuDir := fs.String("emulator-dir", pinBotEnv("EMULATOR_DIR"), "Path to emulator checkout")
	targetBranch := fs.String("target-branch", pinBotDefaultBranch(), "Target base branch")
	dryRun := fs.Bool("dry-run", false, "Plan Wave 1 without executing zig/git/GitHub mutations")
	asJSON := fs.Bool("json", false, "Emit JSON result")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if fs.NArg() != 0 {
		return errors.New("pin-bot wave1 accepts no positional arguments")
	}
	var gh pinbot.GitHubAPI
	if !*dryRun {
		var err error
		gh, err = pinBotGitHubFromEnv()
		if err != nil {
			return err
		}
	}
	res, err := pinbot.RunWave1(ctx, pinbot.Wave1Request{
		LeafRepo:     *leafRepo,
		Tag:          *tag,
		EmulatorDir:  *emuDir,
		TargetBranch: *targetBranch,
		DryRun:       *dryRun,
		GitHub:       gh,
	})
	if err != nil {
		return err
	}
	return writePinBotOutput(stdout, res, *asJSON)
}

func pinBotWave2(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin-bot wave2", flag.ContinueOnError)
	emuSHA := fs.String("emulator-sha", "", "40-hex emulator commit SHA")
	emuZon := fs.String("emulator-zon", "", "Optional local path to emulator build.zig.zon")
	fwDir := fs.String("firmware-dir", pinBotEnv("FIRMWARE_DIR"), "Path to firmware checkout")
	targetBranch := fs.String("target-branch", pinBotDefaultBranch(), "Target base branch")
	dryRun := fs.Bool("dry-run", false, "Plan atomic Wave 2 lockstep commit without mutating files or GitHub")
	asJSON := fs.Bool("json", false, "Emit JSON result")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if fs.NArg() != 0 {
		return errors.New("pin-bot wave2 accepts no positional arguments")
	}
	var gh pinbot.GitHubAPI
	if !*dryRun || *emuZon == "" {
		var err error
		gh, err = pinBotGitHubFromEnv()
		if err != nil && !*dryRun {
			return err
		}
	}
	res, err := pinbot.RunWave2(ctx, pinbot.Wave2Request{
		EmulatorSHA:     *emuSHA,
		EmulatorZonPath: *emuZon,
		FirmwareDir:     *fwDir,
		TargetBranch:    *targetBranch,
		DryRun:          *dryRun,
		GitHub:          gh,
	})
	if err != nil {
		return err
	}
	return writePinBotOutput(stdout, res, *asJSON)
}

func pinBotWave3(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin-bot wave3", flag.ContinueOnError)
	consumerRepo := fs.String("consumer-repo", pinBotEnv("CONSUMER_REPO"), "Downstream consumer repo (bsikar/ra8-dap-ereader or bsikar/ra8-espresso-controller)")
	consumerDir := fs.String("consumer-dir", pinBotEnv("CONSUMER_DIR"), "Path to downstream consumer checkout")
	emuSHA := fs.String("emulator-sha", "", "Optional 40-hex ra8-emulator commit SHA")
	emuZon := fs.String("emulator-zon", "", "Optional local path to ra8-emulator build.zig.zon")
	fwSHA := fs.String("firmware-sha", "", "Optional 40-hex ra8-firmware commit SHA")
	leafRepo := fs.String("leaf-repo", "", "Optional Level-0 leaf repository slug (owner/repo)")
	tag := fs.String("tag", "", "Optional Level-0 release semver tag (vX.Y.Z)")
	targetBranch := fs.String("target-branch", "", "Target base branch (defaults to consumer default branch)")
	dryRun := fs.Bool("dry-run", false, "Plan Wave 3 without mutating files or GitHub")
	asJSON := fs.Bool("json", false, "Emit JSON result")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if fs.NArg() != 0 {
		return errors.New("pin-bot wave3 accepts no positional arguments")
	}
	var gh pinbot.GitHubAPI
	if !*dryRun {
		var err error
		gh, err = pinBotGitHubFromEnv()
		if err != nil {
			return err
		}
	}
	res, err := pinbot.RunWave3(ctx, pinbot.Wave3Request{
		ConsumerRepo:    *consumerRepo,
		ConsumerDir:     *consumerDir,
		EmulatorSHA:     *emuSHA,
		EmulatorZonPath: *emuZon,
		FirmwareSHA:     *fwSHA,
		LeafRepo:        *leafRepo,
		Tag:             *tag,
		TargetBranch:    *targetBranch,
		DryRun:          *dryRun,
		GitHub:          gh,
	})
	if err != nil {
		return err
	}
	return writePinBotOutput(stdout, res, *asJSON)
}

func pinBotMintToken(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin-bot mint-token", flag.ContinueOnError)
	reposCSV := fs.String("repos", pinBotEnv("REPOS"), "Comma-separated short repository names")
	permsCSV := fs.String("permissions", "contents=write,pull_requests=write", "Comma-separated k=v GitHub App permissions")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if fs.NArg() != 0 || strings.TrimSpace(*reposCSV) == "" {
		return errors.New("pin-bot mint-token requires --repos <repo1,repo2>")
	}
	var repos []string
	for _, r := range strings.Split(*reposCSV, ",") {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			repos = append(repos, trimmed)
		}
	}
	perms, err := parsePermissionsCSV(*permsCSV)
	if err != nil {
		return err
	}
	src, err := pinBotAppSourceFromEnv()
	if err != nil {
		return err
	}
	tok, _, err := src.MintToken(ctx, repos, perms)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, tok)
	return nil
}

func pinBotParityDispatch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin-bot parity-dispatch", flag.ContinueOnError)
	sha := fs.String("sha", "", "40-hex target-model commit SHA")
	zigHash := fs.String("zig-hash", "", "Expected Zig multihash for ra8_target_model")
	prNum := fs.Int("pr", 0, "Optional target-model PR number")
	fwRef := fs.String("firmware-ref", pinBotDefaultBranch(), "Target firmware repository ref")
	workflowFile := fs.String("workflow-file", pinbot.TargetModelParityWorkflow, "Target workflow filename")
	dryRun := fs.Bool("dry-run", false, "Validate and print dispatch payload without calling GitHub")
	asJSON := fs.Bool("json", false, "Emit JSON result")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if fs.NArg() != 0 {
		return errors.New("pin-bot parity-dispatch accepts no positional arguments")
	}
	var gh pinbot.GitHubAPI
	if !*dryRun {
		var err error
		gh, err = pinBotGitHubFromEnv()
		if err != nil {
			return err
		}
	}
	res, err := pinbot.DispatchSiliconParity(ctx, pinbot.SiliconParityRequest{
		TargetModelSHA:     *sha,
		TargetModelZigHash: *zigHash,
		PRNumber:           *prNum,
		FirmwareRef:        *fwRef,
		WorkflowFile:       *workflowFile,
		DryRun:             *dryRun,
		GitHub:             gh,
	})
	if err != nil {
		return err
	}
	return writePinBotOutput(stdout, res, *asJSON)
}

func pinBotAppSourceFromEnv() (*pinbot.AppTokenSource, error) {
	appID := pinBotEnv("APP_ID")
	instRaw := pinBotEnv("INSTALLATION_ID")
	instID, err := strconv.ParseInt(instRaw, 10, 64)
	if err != nil || instID <= 0 {
		return nil, errors.New("RA8_CI_PIN_BOT_INSTALLATION_ID (or RA8_PIN_BOT_INSTALLATION_ID) must be a positive integer")
	}
	cfg := pinbot.AppConfig{
		AppID:          appID,
		InstallationID: instID,
		PrivateKeyFile: pinBotEnv("PRIVATE_KEY_FILE"),
	}
	if pemEnv := pinBotEnv("PRIVATE_KEY"); pemEnv != "" {
		cfg.PrivateKeyPEM = []byte(pemEnv)
	}
	return pinbot.NewAppTokenSource(cfg)
}

func pinBotGitHubFromEnv() (pinbot.GitHubAPI, error) {
	if tok := pinBotEnv("TOKEN"); tok != "" {
		return pinbot.NewHTTPClientGitHub("", false, nil, tok, nil)
	}
	src, err := pinBotAppSourceFromEnv()
	if err != nil {
		return nil, err
	}
	return pinbot.NewHTTPClientGitHub("", false, src, "", nil)
}

func parsePermissionsCSV(raw string) (map[string]string, error) {
	perms := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || (v != "read" && v != "write") {
			return nil, fmt.Errorf("invalid permission entry %q (expected key=read|write)", entry)
		}
		perms[k] = v
	}
	if len(perms) == 0 {
		return nil, errors.New("at least one permission is required")
	}
	return perms, nil
}

func writePinBotOutput(stdout io.Writer, value any, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(value)
	}
	switch v := value.(type) {
	case pinbot.Wave1Result:
		mode := "applied"
		if v.DryRun {
			mode = "dry-run"
		}
		if _, err := fmt.Fprintf(stdout, "wave1 (%s): %s@%s -> %s (%s <- %s) propagates_to_firmware=%t\n",
			mode, v.LeafRepo, v.Tag, v.TargetRepo, v.TargetBranch, v.RollingBranch, v.PropagatesToFirmware); err != nil {
			return err
		}
		if v.UpdatedHash != "" {
			if _, err := fmt.Fprintf(stdout, "  updated_hash: %s\n", v.UpdatedHash); err != nil {
				return err
			}
		}
		if v.PR != nil && v.PR.URL != "" {
			if _, err := fmt.Fprintf(stdout, "  pr: #%d %s\n", v.PR.Number, v.PR.URL); err != nil {
				return err
			}
		}
		for _, cmd := range v.Commands {
			if _, err := fmt.Fprintf(stdout, "  cmd: %s\n", cmd); err != nil {
				return err
			}
		}
		return nil
	case pinbot.Wave2Result:
		mode := "applied"
		if v.DryRun {
			mode = "dry-run"
		}
		if _, err := fmt.Fprintf(stdout, "wave2 (%s): emulator=%s -> %s (%s <- %s) updates=%d diamond_ok=%t\n",
			mode, v.EmulatorSHA, v.TargetRepo, v.TargetBranch, v.RollingBranch, len(v.AtomicUpdates), v.DiamondPostPass); err != nil {
			return err
		}
		if v.PR != nil && v.PR.URL != "" {
			if _, err := fmt.Fprintf(stdout, "  pr: #%d %s\n", v.PR.Number, v.PR.URL); err != nil {
				return err
			}
		}
		for _, step := range v.AtomicUpdates {
			if _, err := fmt.Fprintf(stdout, "  update: %s %s (%s)\n", step.ZonFile, step.DepName, step.TarballURL); err != nil {
				return err
			}
		}
		return nil
	case pinbot.SiliconParityResult:
		mode := "dispatched"
		if v.DryRun {
			mode = "dry-run"
		}
		if _, err := fmt.Fprintf(stdout, "parity-dispatch (%s): repo=%s workflow=%s ref=%s dispatched=%t\n",
			mode, v.TargetRepo, v.WorkflowFile, v.FirmwareRef, v.Dispatched); err != nil {
			return err
		}
		if len(v.Inputs) > 0 {
			keys := make([]string, 0, len(v.Inputs))
			for k := range v.Inputs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if _, err := fmt.Fprintf(stdout, "  %s=%s\n", k, v.Inputs[k]); err != nil {
					return err
				}
			}
		}
		return nil
	default:
		_, err := fmt.Fprintf(stdout, "%v\n", value)
		return err
	}
}
