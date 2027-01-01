// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CommandRunner executes external tools (zig, git) in a working directory.
type CommandRunner interface {
	Run(ctx context.Context, dir, name string, args ...string) (string, error)
}

// ExecRunner executes real OS subprocesses.
type ExecRunner struct{}

// Run executes name with args inside dir and returns combined stdout/stderr.
func (ExecRunner) Run(ctx context.Context, dir, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// Wave1Request configures Wave 1 propagation from a Level-0 leaf release tag to
// bsikar/ra8-emulator.
type Wave1Request struct {
	LeafRepo     string
	Tag          string
	EmulatorDir  string
	TargetBranch string
	DryRun       bool
	Runner       CommandRunner
	GitHub       GitHubAPI
}

// Wave1Result reports the planned or executed Wave 1 propagation.
type Wave1Result struct {
	LeafRepo             string           `json:"leaf_repo"`
	DepName              string           `json:"dep_name"`
	Tag                  string           `json:"tag"`
	TarballURL           string           `json:"tarball_url"`
	TargetRepo           string           `json:"target_repo"`
	TargetBranch         string           `json:"target_branch"`
	RollingBranch        string           `json:"rolling_branch"`
	PRTitle              string           `json:"pr_title"`
	EnforceLazy          bool             `json:"enforce_lazy"`
	PropagatesToFirmware bool             `json:"propagates_to_firmware"`
	DryRun               bool             `json:"dry_run"`
	UpdatedHash          string           `json:"updated_hash,omitempty"`
	Commands             []string         `json:"commands"`
	PR                   *RollingPRResult `json:"pr,omitempty"`
}

// RunWave1 executes (or plans in DryRun mode) Wave 1 leaf tag propagation:
//   - Validates leaf repo & semver tag.
//   - Runs `zig fetch --save=<dep> <tag-tarball>` in ra8-emulator.
//   - Preserves `.lazy = true` for zig_mcp (which terminates at Wave 1 and never
//     touches ra8-firmware).
//   - Commits on rolling branch `pin-bot/wave1-<dep>` and upserts rolling PR
//     targeting `dev` via GitHub App token so CI triggers automatically.
func RunWave1(ctx context.Context, req Wave1Request) (Wave1Result, error) {
	leaf, ok := LookupLeafByRepo(req.LeafRepo)
	if !ok {
		return Wave1Result{}, fmt.Errorf("unknown Level-0 leaf repo %q", req.LeafRepo)
	}
	tarballURL, err := ArchiveTagURL(leaf.Repo, req.Tag)
	if err != nil {
		return Wave1Result{}, err
	}
	targetBranch := req.TargetBranch
	if targetBranch == "" {
		targetBranch = DefaultTargetBranch
	}
	rollingBranch := "pin-bot/wave1-" + leaf.DepName
	prTitle := fmt.Sprintf("chore(deps): bump %s to %s", leaf.DepName, req.Tag)

	res := Wave1Result{
		LeafRepo:             leaf.Repo,
		DepName:              leaf.DepName,
		Tag:                  req.Tag,
		TarballURL:           tarballURL,
		TargetRepo:           EmulatorRepo,
		TargetBranch:         targetBranch,
		RollingBranch:        rollingBranch,
		PRTitle:              prTitle,
		EnforceLazy:          leaf.EmulatorLazy,
		PropagatesToFirmware: leaf.PropagatesToFirmware,
		DryRun:               req.DryRun,
		Commands: []string{
			fmt.Sprintf("zig fetch --save=%s %s", leaf.DepName, tarballURL),
		},
	}

	if req.DryRun {
		return res, nil
	}
	if strings.TrimSpace(req.EmulatorDir) == "" {
		return Wave1Result{}, errors.New("EmulatorDir is required for non-dry-run Wave 1")
	}
	runner := req.Runner
	if runner == nil {
		runner = ExecRunner{}
	}

	if _, err := runner.Run(ctx, req.EmulatorDir, "zig", "fetch", "--save="+leaf.DepName, tarballURL); err != nil {
		return Wave1Result{}, err
	}

	zonPath := filepath.Join(req.EmulatorDir, "build.zig.zon")
	rawBytes, err := os.ReadFile(zonPath)
	if err != nil {
		return Wave1Result{}, fmt.Errorf("read updated %s: %w", zonPath, err)
	}
	zonSrc := string(rawBytes)
	if leaf.EmulatorLazy {
		zonSrc, err = EnsureDependencyLazy(zonSrc, leaf.DepName)
		if err != nil {
			return Wave1Result{}, err
		}
		if err := os.WriteFile(zonPath, []byte(zonSrc), 0o644); err != nil {
			return Wave1Result{}, fmt.Errorf("write lazy-preserved %s: %w", zonPath, err)
		}
	}

	manifest, err := ParseZon(zonSrc)
	if err != nil {
		return Wave1Result{}, fmt.Errorf("validate updated %s: %w", zonPath, err)
	}
	dep, exists := manifest.Dependencies[leaf.DepName]
	if !exists || dep.URL != tarballURL || dep.Hash == "" {
		return Wave1Result{}, fmt.Errorf("updated %s missing expected pin for %s (%s)", zonPath, leaf.DepName, tarballURL)
	}
	if leaf.EmulatorLazy && !dep.Lazy {
		return Wave1Result{}, fmt.Errorf("updated %s dropped .lazy = true on %s", zonPath, leaf.DepName)
	}
	res.UpdatedHash = dep.Hash

	if _, err := runner.Run(ctx, req.EmulatorDir, "git", "checkout", "-B", rollingBranch); err != nil {
		return Wave1Result{}, err
	}
	if _, err := runner.Run(ctx, req.EmulatorDir, "git", "add", "build.zig.zon"); err != nil {
		return Wave1Result{}, err
	}
	commitMsg := fmt.Sprintf("%s\n\nWave 1 automated leaf pin from %s@%s.\nPropagates-To-Firmware: %t",
		prTitle, leaf.Repo, req.Tag, leaf.PropagatesToFirmware)
	if _, err := runner.Run(ctx, req.EmulatorDir, "git", "commit", "-m", commitMsg); err != nil {
		return Wave1Result{}, err
	}
	if _, err := runner.Run(ctx, req.EmulatorDir, "git", "push", "--force-with-lease", "origin", rollingBranch); err != nil {
		return Wave1Result{}, err
	}

	if req.GitHub != nil {
		pr, err := req.GitHub.UpsertRollingPR(ctx, RollingPRRequest{
			Repo:  EmulatorRepo,
			Head:  rollingBranch,
			Base:  targetBranch,
			Title: prTitle,
			Body:  formatWave1PRBody(res),
		})
		if err != nil {
			return Wave1Result{}, err
		}
		res.PR = &pr
	}
	return res, nil
}

// Wave2Request configures Wave 2 lockstep propagation from ra8-emulator@dev to
// bsikar/ra8-firmware.
type Wave2Request struct {
	EmulatorSHA     string
	EmulatorZonPath string
	FirmwareDir     string
	TargetBranch    string
	DryRun          bool
	Runner          CommandRunner
	GitHub          GitHubAPI
}

// PinUpdateStep records one atomic ZON pin update inside a Wave 2 commit.
type PinUpdateStep struct {
	ZonFile    string `json:"zon_file"`
	DepName    string `json:"dep_name"`
	TarballURL string `json:"tarball_url"`
	TargetHash string `json:"target_hash,omitempty"`
}

// Wave2Result reports the planned or executed atomic Wave 2 lockstep commit.
type Wave2Result struct {
	EmulatorSHA        string           `json:"emulator_sha"`
	EmulatorURL        string           `json:"emulator_url"`
	TargetRepo         string           `json:"target_repo"`
	TargetBranch       string           `json:"target_branch"`
	RollingBranch      string           `json:"rolling_branch"`
	PRTitle            string           `json:"pr_title"`
	DryRun             bool             `json:"dry_run"`
	AtomicUpdates      []PinUpdateStep  `json:"atomic_updates"`
	RootZonTouched     bool             `json:"root_zon_touched"`
	TestsEILZonTouched bool             `json:"tests_eil_zon_touched,omitempty"`
	DiamondPostPass    bool             `json:"diamond_post_pass"`
	DiamondReport      DiamondReport    `json:"diamond_report"`
	PR                 *RollingPRResult `json:"pr,omitempty"`
}

// RunWave2 executes (or plans in DryRun mode) Wave 2 atomic lockstep propagation:
//   - Reads ra8-emulator/build.zig.zon at EmulatorSHA.
//   - Updates tools/eil_harness/build.zig.zon (`ra8_emulator`).
//   - Atomically syncs any changed shared leaf (`fw_rpc`, `ra8_target_model`) in
//     root ra8-firmware/build.zig.zon in the exact same commit.
//   - Never touches zig_mcp in ra8-firmware.
//   - Verifies CheckDiamondPins passes before committing or opening the rolling PR.
func RunWave2(ctx context.Context, req Wave2Request) (Wave2Result, error) {
	emuURL, err := ArchiveCommitURL(EmulatorRepo, req.EmulatorSHA)
	if err != nil {
		return Wave2Result{}, err
	}
	if strings.TrimSpace(req.FirmwareDir) == "" {
		return Wave2Result{}, errors.New("FirmwareDir is required for Wave 2")
	}
	targetBranch := req.TargetBranch
	if targetBranch == "" {
		targetBranch = DefaultTargetBranch
	}

	emuManifest, err := loadEmulatorManifest(ctx, req)
	if err != nil {
		return Wave2Result{}, err
	}
	fwZonPath := filepath.Join(req.FirmwareDir, "build.zig.zon")
	harnessZonPath := filepath.Join(req.FirmwareDir, FirmwareHarnessZonPath)
	testsEILZonPath := filepath.Join(req.FirmwareDir, FirmwareTestsEILZonPath)
	fwManifest, err := ParseZonFile(fwZonPath)
	if err != nil {
		return Wave2Result{}, err
	}
	harnessManifest, err := ParseZonFile(harnessZonPath)
	if err != nil {
		return Wave2Result{}, err
	}
	var testsEILManifest *ZonManifest
	if _, statErr := os.Stat(testsEILZonPath); statErr == nil {
		m, parseErr := ParseZonFile(testsEILZonPath)
		if parseErr != nil {
			return Wave2Result{}, parseErr
		}
		testsEILManifest = &m
	}

	updates := []PinUpdateStep{
		{
			ZonFile:    FirmwareHarnessZonPath,
			DepName:    EmulatorDepName,
			TarballURL: emuURL,
		},
	}
	rootTouched := false
	testsEILTouched := false
	if testsEILManifest != nil {
		if _, hasEmu := testsEILManifest.Dependencies[EmulatorDepName]; hasEmu {
			updates = append(updates, PinUpdateStep{
				ZonFile:    FirmwareTestsEILZonPath,
				DepName:    EmulatorDepName,
				TarballURL: emuURL,
			})
			testsEILTouched = true
		}
	}
	for _, leaf := range SharedDiamondLeaves() {
		emuDep, hasEmu := emuManifest.Dependencies[leaf.DepName]
		if !hasEmu || emuDep.URL == "" || emuDep.Hash == "" {
			return Wave2Result{}, fmt.Errorf("ra8-emulator/build.zig.zon at %s missing pinned leaf %q", req.EmulatorSHA, leaf.DepName)
		}
		fwDep := fwManifest.Dependencies[leaf.DepName]
		if fwDep.Hash != emuDep.Hash || fwDep.URL != emuDep.URL {
			updates = append(updates, PinUpdateStep{
				ZonFile:    "build.zig.zon",
				DepName:    leaf.DepName,
				TarballURL: emuDep.URL,
				TargetHash: emuDep.Hash,
			})
			rootTouched = true
		}
		if hDep, hasHarnessLeaf := harnessManifest.Dependencies[leaf.DepName]; hasHarnessLeaf {
			if hDep.Hash != emuDep.Hash || hDep.URL != emuDep.URL {
				updates = append(updates, PinUpdateStep{
					ZonFile:    FirmwareHarnessZonPath,
					DepName:    leaf.DepName,
					TarballURL: emuDep.URL,
					TargetHash: emuDep.Hash,
				})
			}
		}
		if testsEILManifest != nil {
			if tDep, hasTestsLeaf := testsEILManifest.Dependencies[leaf.DepName]; hasTestsLeaf {
				if tDep.Hash != emuDep.Hash || tDep.URL != emuDep.URL {
					updates = append(updates, PinUpdateStep{
						ZonFile:    FirmwareTestsEILZonPath,
						DepName:    leaf.DepName,
						TarballURL: emuDep.URL,
						TargetHash: emuDep.Hash,
					})
					testsEILTouched = true
				}
			}
		}
	}

	shortSHA := req.EmulatorSHA[:8]
	rollingBranch := "pin-bot/wave2-ra8-emulator"
	prTitle := fmt.Sprintf("chore(deps): bump ra8_emulator to %s", shortSHA)
	if rootTouched {
		prTitle = fmt.Sprintf("chore(deps): lockstep bump ra8_emulator to %s and shared leaves", shortSHA)
	}

	res := Wave2Result{
		EmulatorSHA:        req.EmulatorSHA,
		EmulatorURL:        emuURL,
		TargetRepo:         FirmwareRepo,
		TargetBranch:       targetBranch,
		RollingBranch:      rollingBranch,
		PRTitle:            prTitle,
		DryRun:             req.DryRun,
		AtomicUpdates:      updates,
		RootZonTouched:     rootTouched,
		TestsEILZonTouched: testsEILTouched,
	}

	if req.DryRun {
		simFW := cloneManifest(fwManifest)
		simHarness := cloneManifest(harnessManifest)
		var simTestsEIL *ZonManifest
		if testsEILManifest != nil {
			cp := cloneManifest(*testsEILManifest)
			simTestsEIL = &cp
		}
		const dryRunEmuHash = "ra8_emulator-0.0.0-dryrun-placeholder-hash"
		for _, upd := range updates {
			hash := upd.TargetHash
			if hash == "" && upd.DepName == EmulatorDepName {
				hash = dryRunEmuHash
			}
			dep := ZonDependency{Name: upd.DepName, URL: upd.TarballURL, Hash: hash}
			switch upd.ZonFile {
			case "build.zig.zon":
				simFW.Dependencies[upd.DepName] = dep
			case FirmwareHarnessZonPath:
				simHarness.Dependencies[upd.DepName] = dep
			case FirmwareTestsEILZonPath:
				if simTestsEIL != nil {
					simTestsEIL.Dependencies[upd.DepName] = dep
				}
			}
		}
		report := CheckDiamondPins(DiamondInput{
			Firmware: simFW,
			Emulator: emuManifest,
			Harness:  &simHarness,
			TestsEIL: simTestsEIL,
		})
		res.DiamondReport = report
		res.DiamondPostPass = report.OK
		if !report.OK {
			return res, fmt.Errorf("wave2 dry-run failed check_diamond_pins: %d violation(s)", len(report.Violations))
		}
		return res, nil
	}

	runner := req.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	stagedFiles := []string{FirmwareHarnessZonPath}
	for _, upd := range updates {
		workDir := req.FirmwareDir
		switch upd.ZonFile {
		case FirmwareHarnessZonPath:
			workDir = filepath.Dir(harnessZonPath)
		case FirmwareTestsEILZonPath:
			workDir = filepath.Dir(testsEILZonPath)
			stagedFiles = append(stagedFiles, FirmwareTestsEILZonPath)
		case "build.zig.zon":
			stagedFiles = append(stagedFiles, "build.zig.zon")
		}
		if _, err := runner.Run(ctx, workDir, "zig", "fetch", "--save="+upd.DepName, upd.TarballURL); err != nil {
			return res, err
		}
	}

	updatedFW, err := ParseZonFile(fwZonPath)
	if err != nil {
		return res, err
	}
	updatedHarness, err := ParseZonFile(harnessZonPath)
	if err != nil {
		return res, err
	}
	var updatedTestsEIL *ZonManifest
	if testsEILManifest != nil {
		m, parseErr := ParseZonFile(testsEILZonPath)
		if parseErr != nil {
			return res, parseErr
		}
		updatedTestsEIL = &m
	}
	report := CheckDiamondPins(DiamondInput{
		Firmware: updatedFW,
		Emulator: emuManifest,
		Harness:  &updatedHarness,
		TestsEIL: updatedTestsEIL,
	})
	res.DiamondReport = report
	res.DiamondPostPass = report.OK
	if !report.OK {
		return res, fmt.Errorf("post-fetch check_diamond_pins failed (%d violation(s)); refusing to commit skewed pins", len(report.Violations))
	}

	if _, err := runner.Run(ctx, req.FirmwareDir, "git", "checkout", "-B", rollingBranch); err != nil {
		return res, err
	}
	addArgs := append([]string{"add"}, dedupeStrings(stagedFiles)...)
	if _, err := runner.Run(ctx, req.FirmwareDir, "git", addArgs...); err != nil {
		return res, err
	}
	commitMsg := fmt.Sprintf("%s\n\nWave 2 atomic lockstep pin for %s@%s.\nRoot-Zon-Touched: %t\nDiamond-Coherence: PASS",
		prTitle, EmulatorRepo, req.EmulatorSHA, rootTouched)
	if _, err := runner.Run(ctx, req.FirmwareDir, "git", "commit", "-m", commitMsg); err != nil {
		return res, err
	}
	if _, err := runner.Run(ctx, req.FirmwareDir, "git", "push", "--force-with-lease", "origin", rollingBranch); err != nil {
		return res, err
	}

	if req.GitHub != nil {
		pr, err := req.GitHub.UpsertRollingPR(ctx, RollingPRRequest{
			Repo:  FirmwareRepo,
			Head:  rollingBranch,
			Base:  targetBranch,
			Title: prTitle,
			Body:  formatWave2PRBody(res),
		})
		if err != nil {
			return res, err
		}
		res.PR = &pr
	}
	return res, nil
}

func loadEmulatorManifest(ctx context.Context, req Wave2Request) (ZonManifest, error) {
	if strings.TrimSpace(req.EmulatorZonPath) != "" {
		return ParseZonFile(req.EmulatorZonPath)
	}
	if req.GitHub == nil {
		return ZonManifest{}, errors.New("either EmulatorZonPath or GitHub client is required to read ra8-emulator/build.zig.zon")
	}
	src, err := req.GitHub.FetchFileAtRef(ctx, EmulatorRepo, "build.zig.zon", req.EmulatorSHA)
	if err != nil {
		return ZonManifest{}, err
	}
	return ParseZon(src)
}

func cloneManifest(m ZonManifest) ZonManifest {
	cp := m
	cp.Dependencies = make(map[string]ZonDependency, len(m.Dependencies))
	for k, v := range m.Dependencies {
		cp.Dependencies[k] = v
	}
	return cp
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func formatWave1PRBody(r Wave1Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Wave 1 Leaf Pin Update\n\n")
	fmt.Fprintf(&b, "- **Leaf:** `%s` (`%s`)\n", r.LeafRepo, r.Tag)
	fmt.Fprintf(&b, "- **Tarball:** `%s`\n", r.TarballURL)
	if r.UpdatedHash != "" {
		fmt.Fprintf(&b, "- **Zig Hash:** `%s`\n", r.UpdatedHash)
	}
	fmt.Fprintf(&b, "- **Lazy Pin Preserved:** `%t`\n", r.EnforceLazy)
	fmt.Fprintf(&b, "- **Propagates to `ra8-firmware` in Wave 2:** `%t`\n", r.PropagatesToFirmware)
	return b.String()
}

func formatWave2PRBody(r Wave2Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Wave 2 Lockstep Pin Update\n\n")
	fmt.Fprintf(&b, "- **Emulator Commit:** `%s`\n", r.EmulatorSHA)
	fmt.Fprintf(&b, "- **Root `build.zig.zon` Touched:** `%t`\n", r.RootZonTouched)
	fmt.Fprintf(&b, "- **Diamond Coherence Gate (`check_diamond_pins`):** `PASS`\n\n")
	fmt.Fprintf(&b, "### Atomic Updates (Single Commit)\n")
	for _, u := range r.AtomicUpdates {
		fmt.Fprintf(&b, "- `%s`: `.%s` -> `%s`\n", u.ZonFile, u.DepName, u.TarballURL)
	}
	return b.String()
}
