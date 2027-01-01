// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Wave3Request configures downstream consumer pin propagation to
// bsikar/ra8-dap-ereader or bsikar/ra8-espresso-controller.
type Wave3Request struct {
	ConsumerRepo    string
	ConsumerDir     string
	EmulatorSHA     string
	EmulatorZonPath string
	FirmwareSHA     string
	LeafRepo        string
	Tag             string
	TargetBranch    string
	DryRun          bool
	Runner          CommandRunner
	GitHub          GitHubAPI
}

// Wave3Result reports the planned or executed Wave 3 downstream pin update.
type Wave3Result struct {
	ConsumerRepo  string           `json:"consumer_repo"`
	TargetBranch  string           `json:"target_branch"`
	RollingBranch string           `json:"rolling_branch"`
	PRTitle       string           `json:"pr_title"`
	DryRun        bool             `json:"dry_run"`
	PreserveLazy  bool             `json:"preserve_lazy"`
	Updates       []PinUpdateStep  `json:"updates"`
	NoOp          bool             `json:"no_op,omitempty"`
	PR            *RollingPRResult `json:"pr,omitempty"`
}

// RunWave3 executes (or plans in DryRun mode) Wave 3 pin propagation for
// downstream product repositories (ra8-dap-ereader, ra8-espresso-controller).
func RunWave3(ctx context.Context, req Wave3Request) (Wave3Result, error) {
	spec, ok := LookupDownstreamConsumer(req.ConsumerRepo)
	if !ok {
		return Wave3Result{}, fmt.Errorf("unsupported Wave 3 consumer repository %q", req.ConsumerRepo)
	}
	if req.EmulatorSHA == "" && req.FirmwareSHA == "" && req.LeafRepo == "" {
		return Wave3Result{}, errors.New("wave3 requires at least one of EmulatorSHA, FirmwareSHA, or LeafRepo+Tag")
	}

	candidates := make([]PinUpdateStep, 0, 4)
	titleParts := make([]string, 0, 3)

	if req.EmulatorSHA != "" {
		emuURL, err := ArchiveCommitURL(EmulatorRepo, req.EmulatorSHA)
		if err != nil {
			return Wave3Result{}, err
		}
		candidates = append(candidates, PinUpdateStep{
			ZonFile:    "build.zig.zon",
			DepName:    EmulatorDepName,
			TarballURL: emuURL,
		})
		titleParts = append(titleParts, "ra8_emulator@"+req.EmulatorSHA[:8])

		if strings.TrimSpace(req.EmulatorZonPath) != "" {
			emuMan, err := ParseZonFile(req.EmulatorZonPath)
			if err != nil {
				return Wave3Result{}, err
			}
			for _, leaf := range SharedDiamondLeaves() {
				if dep, exists := emuMan.Dependencies[leaf.DepName]; exists && dep.URL != "" && dep.Hash != "" {
					candidates = append(candidates, PinUpdateStep{
						ZonFile:    "build.zig.zon",
						DepName:    leaf.DepName,
						TarballURL: dep.URL,
						TargetHash: dep.Hash,
					})
				}
			}
		}
	}

	if req.FirmwareSHA != "" {
		fwURL, err := ArchiveCommitURL(FirmwareRepo, req.FirmwareSHA)
		if err != nil {
			return Wave3Result{}, err
		}
		candidates = append(candidates, PinUpdateStep{
			ZonFile:    "build.zig.zon",
			DepName:    FirmwareDepName,
			TarballURL: fwURL,
		})
		titleParts = append(titleParts, "ra8_firmware@"+req.FirmwareSHA[:8])
	}

	if req.LeafRepo != "" {
		leaf, ok := LookupEcosystemLeafByRepo(req.LeafRepo)
		if !ok {
			return Wave3Result{}, fmt.Errorf("unknown ecosystem leaf repo %q", req.LeafRepo)
		}
		leafURL, err := ArchiveTagURL(leaf.Repo, req.Tag)
		if err != nil {
			return Wave3Result{}, err
		}
		candidates = append(candidates, PinUpdateStep{
			ZonFile:    "build.zig.zon",
			DepName:    leaf.DepName,
			TarballURL: leafURL,
		})
		titleParts = append(titleParts, leaf.DepName+"@"+req.Tag)
	}

	targetBranch := req.TargetBranch
	if targetBranch == "" {
		targetBranch = spec.DefaultBranch
	}

	var consumerManifest *ZonManifest
	if strings.TrimSpace(req.ConsumerDir) != "" {
		zonPath := filepath.Join(req.ConsumerDir, "build.zig.zon")
		m, err := ParseZonFile(zonPath)
		if err != nil {
			return Wave3Result{}, err
		}
		consumerManifest = &m
	} else if !req.DryRun {
		return Wave3Result{}, errors.New("ConsumerDir is required for non-dry-run Wave 3")
	}

	updates := make([]PinUpdateStep, 0, len(candidates))
	seenDep := make(map[string]struct{}, len(candidates))
	for _, cand := range candidates {
		if !slices.Contains(spec.AllowedDeps, cand.DepName) {
			continue
		}
		if _, dup := seenDep[cand.DepName]; dup {
			continue
		}
		if consumerManifest != nil {
			cur, declared := consumerManifest.Dependencies[cand.DepName]
			if !declared {
				continue
			}
			if cur.URL == cand.TarballURL && (cand.TargetHash == "" || cur.Hash == cand.TargetHash) {
				continue
			}
		}
		seenDep[cand.DepName] = struct{}{}
		updates = append(updates, cand)
	}

	rollingBranch := "pin-bot/wave3-" + spec.ShortName
	prTitle := "chore(deps): bump " + strings.Join(titleParts, ", ")

	res := Wave3Result{
		ConsumerRepo:  spec.Repo,
		TargetBranch:  targetBranch,
		RollingBranch: rollingBranch,
		PRTitle:       prTitle,
		DryRun:        req.DryRun,
		PreserveLazy:  spec.PreserveLazy,
		Updates:       updates,
		NoOp:          len(updates) == 0,
	}
	if req.DryRun || len(updates) == 0 {
		return res, nil
	}

	runner := req.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	for _, upd := range updates {
		if _, err := runner.Run(ctx, req.ConsumerDir, "zig", "fetch", "--save="+upd.DepName, upd.TarballURL); err != nil {
			return res, err
		}
	}

	zonPath := filepath.Join(req.ConsumerDir, "build.zig.zon")
	rawBytes, err := os.ReadFile(zonPath)
	if err != nil {
		return res, fmt.Errorf("read updated %s: %w", zonPath, err)
	}
	zonSrc := string(rawBytes)
	if spec.PreserveLazy {
		for _, upd := range updates {
			zonSrc, err = EnsureDependencyLazy(zonSrc, upd.DepName)
			if err != nil {
				return res, err
			}
		}
		if err := os.WriteFile(zonPath, []byte(zonSrc), 0o644); err != nil {
			return res, fmt.Errorf("write lazy-preserved %s: %w", zonPath, err)
		}
	}

	updated, err := ParseZon(zonSrc)
	if err != nil {
		return res, fmt.Errorf("validate updated %s: %w", zonPath, err)
	}
	for i, upd := range updates {
		dep, exists := updated.Dependencies[upd.DepName]
		if !exists || dep.URL != upd.TarballURL || dep.Hash == "" {
			return res, fmt.Errorf("updated %s missing expected pin for %s (%s)", zonPath, upd.DepName, upd.TarballURL)
		}
		if spec.PreserveLazy && !dep.Lazy {
			return res, fmt.Errorf("updated %s dropped .lazy = true on %s", zonPath, upd.DepName)
		}
		res.Updates[i].TargetHash = dep.Hash
	}

	if _, err := runner.Run(ctx, req.ConsumerDir, "git", "checkout", "-B", rollingBranch); err != nil {
		return res, err
	}
	if _, err := runner.Run(ctx, req.ConsumerDir, "git", "add", "build.zig.zon"); err != nil {
		return res, err
	}
	commitMsg := fmt.Sprintf("%s\n\nWave 3 automated consumer pin update for %s.\nLazy-Pins-Preserved: %t",
		prTitle, spec.Repo, spec.PreserveLazy)
	if _, err := runner.Run(ctx, req.ConsumerDir, "git", "commit", "-m", commitMsg); err != nil {
		return res, err
	}
	if _, err := runner.Run(ctx, req.ConsumerDir, "git", "push", "--force-with-lease", "origin", rollingBranch); err != nil {
		return res, err
	}

	if req.GitHub != nil {
		pr, err := req.GitHub.UpsertRollingPR(ctx, RollingPRRequest{
			Repo:  spec.Repo,
			Head:  rollingBranch,
			Base:  targetBranch,
			Title: prTitle,
			Body:  formatWave3PRBody(res),
		})
		if err != nil {
			return res, err
		}
		res.PR = &pr
	}
	return res, nil
}

func formatWave3PRBody(r Wave3Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Wave 3 Downstream Consumer Pin Update\n\n")
	fmt.Fprintf(&b, "- **Repository:** `%s`\n", r.ConsumerRepo)
	fmt.Fprintf(&b, "- **Target Branch:** `%s`\n", r.TargetBranch)
	fmt.Fprintf(&b, "- **Lazy Pins Preserved:** `%t`\n\n", r.PreserveLazy)
	fmt.Fprintf(&b, "### Updated Pins\n\n")
	for _, u := range r.Updates {
		fmt.Fprintf(&b, "- `%s` (`%s`): `%s`", u.DepName, u.ZonFile, u.TarballURL)
		if u.TargetHash != "" {
			fmt.Fprintf(&b, " (`%s`)", u.TargetHash)
		}
		fmt.Fprintln(&b)
	}
	return b.String()
}
