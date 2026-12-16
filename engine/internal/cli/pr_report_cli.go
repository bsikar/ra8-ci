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
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/prreport"
)

const commentPRUsage = "usage: ra8-ci github comment-pr [--repo OWNER/REPO] --pr NUMBER --input REPORT_JSON [--token-env GITHUB_TOKEN] [--api-base URL] [--dry-run] [--json]"

func githubCommentPRCommand(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github comment-pr requires a context and output writer")
	}
	flags := flag.NewFlagSet("github comment-pr", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	repoFlag := flags.String("repo", "", "repository slug (owner/repo)")
	prNumber := flags.Int("pr", 0, "pull request number")
	inputPath := flags.String("input", "", "path to prreport JSON input file")
	tokenEnv := flags.String("token-env", "GITHUB_TOKEN", "environment variable containing GitHub token")
	apiBase := flags.String("api-base", "", "GitHub REST API origin")
	dryRun := flags.Bool("dry-run", false, "render markdown without posting to GitHub")
	jsonOut := flags.Bool("json", false, "output JSON result")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", commentPRUsage, err)
	}
	if flags.NArg() != 0 || strings.TrimSpace(*inputPath) == "" {
		return errors.New(commentPRUsage)
	}

	raw, err := os.ReadFile(strings.TrimSpace(*inputPath))
	if err != nil {
		return fmt.Errorf("read PR report JSON: %w", err)
	}
	var report prreport.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		return fmt.Errorf("decode PR report JSON: %w", err)
	}
	if strings.TrimSpace(*repoFlag) != "" {
		report.Repository = strings.TrimSpace(*repoFlag)
	} else if report.Repository == "" {
		if cfgRepo, repoErr := configuredRepository(); repoErr == nil {
			report.Repository = cfgRepo
		}
	}
	if *prNumber > 0 {
		report.PRNumber = *prNumber
	}

	token := ""
	if !*dryRun {
		token = strings.TrimSpace(os.Getenv(strings.TrimSpace(*tokenEnv)))
	}
	res, err := prreport.UpsertPRComment(ctx, prreport.GitHubCommentConfig{
		APIBaseURL: strings.TrimSpace(*apiBase),
		Token:      token,
		DryRun:     *dryRun,
	}, report)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(out, res)
	}
	if *dryRun {
		_, err = fmt.Fprintln(out, res.Body)
		return err
	}
	_, err = fmt.Fprintf(out, "%s comment_id=%d %s\n", res.Action, res.CommentID, res.HTMLURL)
	return err
}
