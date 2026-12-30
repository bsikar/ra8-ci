// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/dashboard"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

type doctorOptions struct {
	MCPURL    string
	StrictRA8 bool
}

func doctorCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit JSON report")
	mcpURL := fs.String("mcp-url", "", "Optional hosted MCP base URL to probe read-only (falls back to RA8_CI_MCP_HEALTH_URL)")
	strictRA8 := fs.Bool("strict-ra8", false, "Require RA8-specific RFC 0002 catalog tasks even in non-RA8 repositories")
	if helped, err := parseFlagSet(fs, args, stderr); err != nil {
		fmt.Fprintln(stderr, "ra8-ci:", err)
		return 2
	} else if helped {
		return 0
	}
	if fs.NArg() != 0 {
		return usageError("doctor takes no positional arguments")
	}
	report := buildDoctorReportWithConfig(ctx, exec.LookPath, doctorOptions{
		MCPURL:    *mcpURL,
		StrictRA8: *strictRA8,
	})
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "ra8-ci:", err)
			return 1
		}
	} else {
		for _, chk := range report.Checks {
			fmt.Fprintf(stdout, "[%-4s] %-22s %s\n", chk.Status, chk.Name, chk.Detail)
		}
	}
	if !report.OK {
		return 1
	}
	return 0
}

func buildDoctorReport(lookPath func(string) (string, error)) doctorReport {
	return buildDoctorReportWithContext(context.Background(), lookPath)
}

func buildDoctorReportWithContext(ctx context.Context, lookPath func(string) (string, error)) doctorReport {
	return buildDoctorReportWithOptions(ctx, lookPath, "")
}

func buildDoctorReportWithOptions(ctx context.Context, lookPath func(string) (string, error), mcpURL string) doctorReport {
	return buildDoctorReportWithConfig(ctx, lookPath, doctorOptions{MCPURL: mcpURL})
}

func buildDoctorReportWithConfig(ctx context.Context, lookPath func(string) (string, error), opts doctorOptions) doctorReport {
	report := doctorReport{OK: true}

	root, rootErr := findCheckoutRoot()
	if rootErr != nil {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "checkout",
			Status: "WARN",
			Detail: rootErr.Error(),
		})
	} else {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "checkout",
			Status: "PASS",
			Detail: root,
		})
	}

	cat, catErr := loadLocalCatalog()
	if catErr != nil {
		report.OK = false
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "catalog",
			Status: "FAIL",
			Detail: catErr.Error(),
		})
	} else {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "catalog",
			Status: "PASS",
			Detail: fmt.Sprintf("%d task(s), sha256=%s", len(cat.Names()), cat.Digest()),
		})
		if opts.StrictRA8 || isRA8Repository(ctx, root, cat) {
			report.Checks = append(report.Checks, checkCatalogRFC0002Tasks(cat))
		} else {
			report.Checks = append(report.Checks, doctorCheck{
				Name:   "catalog_rfc0002_tasks",
				Status: "SKIP",
				Detail: "non-RA8 repository (pass --strict-ra8 to enforce RA8 RFC 0002 tasks)",
			})
		}
	}

	providers := labsupply.Providers()
	if len(providers) == 0 {
		report.OK = false
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "providers",
			Status: "FAIL",
			Detail: "no labsupply providers registered",
		})
	} else {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "providers",
			Status: "PASS",
			Detail: strings.Join(providers, ", "),
		})
	}

	var runtimes []string
	for _, rt := range []string{"podman", "docker"} {
		if p, err := lookPath(rt); err == nil {
			runtimes = append(runtimes, rt+" ("+p+")")
		}
	}
	if len(runtimes) == 0 {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "container_runtime",
			Status: "WARN",
			Detail: "neither podman nor docker found on PATH (only needed for container driver)",
		})
	} else {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   "container_runtime",
			Status: "PASS",
			Detail: strings.Join(runtimes, ", "),
		})
	}

	for _, tool := range []string{"git", "go"} {
		if p, err := lookPath(tool); err != nil {
			report.Checks = append(report.Checks, doctorCheck{
				Name:   "tool:" + tool,
				Status: "WARN",
				Detail: tool + " not found on PATH",
			})
		} else {
			report.Checks = append(report.Checks, doctorCheck{
				Name:   "tool:" + tool,
				Status: "PASS",
				Detail: p,
			})
		}
	}

	openbaoChk := checkOpenBaoSecretIDTTL(ctx, os.Getenv, provision.LookupAppRoleSecretIDStatus)
	if openbaoChk.Status == "FAIL" {
		report.OK = false
	}
	report.Checks = append(report.Checks, openbaoChk)
	mcpChk := checkMCPHealth(ctx, os.Getenv, opts.MCPURL, dashboard.ProbeMCPHealth)
	if mcpChk.Status == "FAIL" {
		report.OK = false
	}
	report.Checks = append(report.Checks, mcpChk)
	return report
}

func checkOpenBaoSecretIDTTL(
	ctx context.Context,
	getenv func(string) string,
	lookup func(context.Context, provision.AppRoleSecretIDTTLConfig) (provision.AppRoleSecretIDStatus, error),
) doctorCheck {
	const name = "openbao_secret_id_ttl"
	addr := strings.TrimSpace(getenv("RA8_CI_OPENBAO_ADDR"))
	role := strings.TrimSpace(getenv("RA8_CI_OPENBAO_ROLE"))
	caFile := strings.TrimSpace(getenv("RA8_CI_OPENBAO_CA_FILE"))
	if addr == "" && role == "" && caFile == "" {
		return doctorCheck{
			Name:   name,
			Status: "SKIP",
			Detail: "not configured (set RA8_CI_OPENBAO_ADDR, RA8_CI_OPENBAO_ROLE, RA8_CI_OPENBAO_CA_FILE to enable)",
		}
	}
	var missing []string
	if addr == "" {
		missing = append(missing, "RA8_CI_OPENBAO_ADDR")
	}
	if role == "" {
		missing = append(missing, "RA8_CI_OPENBAO_ROLE")
	}
	if caFile == "" {
		missing = append(missing, "RA8_CI_OPENBAO_CA_FILE")
	}
	if len(missing) > 0 {
		return doctorCheck{
			Name:   name,
			Status: "WARN",
			Detail: "incomplete OpenBao TTL config, missing: " + strings.Join(missing, ", "),
		}
	}
	mount := strings.TrimSpace(getenv("RA8_CI_OPENBAO_APPROLE_MOUNT"))
	if mount == "" {
		mount = "auth/approle"
	}
	threshold := provision.DefaultAppRoleSecretIDWarnThreshold
	if rawThreshold := strings.TrimSpace(getenv("RA8_CI_OPENBAO_WARN_THRESHOLD")); rawThreshold != "" {
		parsed, err := time.ParseDuration(rawThreshold)
		if err != nil || parsed < 0 {
			return doctorCheck{
				Name:   name,
				Status: "WARN",
				Detail: "invalid RA8_CI_OPENBAO_WARN_THRESHOLD duration",
			}
		}
		threshold = parsed
	}
	tokenFile := strings.TrimSpace(getenv("RA8_CI_OPENBAO_TOKEN_FILE"))
	roleIDFile := strings.TrimSpace(getenv("RA8_CI_OPENBAO_ROLE_ID_FILE"))
	secretIDFile := strings.TrimSpace(getenv("RA8_CI_OPENBAO_SECRET_ID_FILE"))
	accessorFile := strings.TrimSpace(getenv("RA8_CI_OPENBAO_SECRET_ID_ACCESSOR_FILE"))
	cfg := provision.AppRoleSecretIDTTLConfig{
		Address:              addr,
		AuthMount:            mount,
		RoleName:             role,
		SecretIDFile:         secretIDFile,
		SecretIDAccessorFile: accessorFile,
		TokenFile:            tokenFile,
		CAFile:               caFile,
		WarnThreshold:        threshold,
	}
	if tokenFile == "" && roleIDFile != "" && secretIDFile != "" {
		tok, err := provision.LoginAppRole(ctx, provision.AppRoleConfig{
			Address:      addr,
			AuthMount:    mount,
			RoleIDFile:   roleIDFile,
			SecretIDFile: secretIDFile,
			CAFile:       caFile,
		})
		if err != nil {
			return doctorCheck{
				Name:   name,
				Status: "WARN",
				Detail: "OpenBao AppRole login failed: " + err.Error(),
			}
		}
		defer func() {
			_ = tok.Revoke(ctx)
			tok.Clear()
		}()
		cfg.Token = tok
	}
	status, err := lookup(ctx, cfg)
	if err != nil {
		return doctorCheck{
			Name:   name,
			Status: "WARN",
			Detail: "lookup failed: " + err.Error(),
		}
	}
	switch {
	case status.State == provision.AppRoleSecretIDExpired || status.HTTPStatus == 404:
		if status.HTTPStatus == 404 {
			return doctorCheck{
				Name:   name,
				Status: "FAIL",
				Detail: fmt.Sprintf("role=%s secret_id EXPIRED or not found (HTTP 404); rotate per scripts/secrets/OPENBAO_APPROLE_ROTATION.md", status.RoleName),
			}
		}
		return doctorCheck{
			Name:   name,
			Status: "FAIL",
			Detail: fmt.Sprintf("role=%s secret_id EXPIRED (remaining=%s); rotate per scripts/secrets/OPENBAO_APPROLE_ROTATION.md", status.RoleName, status.Remaining.Round(time.Second)),
		}
	case status.State == provision.AppRoleSecretIDExpiring:
		return doctorCheck{
			Name:   name,
			Status: "WARN",
			Detail: fmt.Sprintf("role=%s secret_id expiring in %s (< %s threshold); rotate per scripts/secrets/OPENBAO_APPROLE_ROTATION.md",
				status.RoleName, status.Remaining.Round(time.Second), status.WarnThreshold.Round(time.Second)),
		}
	case status.NonExpiring:
		return doctorCheck{
			Name:   name,
			Status: "WARN",
			Detail: fmt.Sprintf("role=%s secret_id is non-expiring; set a bounded TTL per scripts/secrets/OPENBAO_APPROLE_ROTATION.md", status.RoleName),
		}
	default:
		return doctorCheck{
			Name:   name,
			Status: "PASS",
			Detail: fmt.Sprintf("role=%s remaining=%s (expires %s)", status.RoleName, status.Remaining.Round(time.Second), status.ExpiresAt.UTC().Format(time.RFC3339)),
		}
	}
}

func isRA8Repository(ctx context.Context, root string, cat *catalog.Catalog) bool {
	if cat != nil {
		if _, ok := cat.Task("eil-harness-build"); ok {
			return true
		}
		if _, ok := cat.Task("emu-cli-canary"); ok {
			return true
		}
	}
	slug, err := configuredRepositoryForRoot(ctx, root)
	if err != nil {
		return false
	}
	_, repo, ok := strings.Cut(strings.ToLower(strings.TrimSpace(slug)), "/")
	if !ok {
		repo = strings.ToLower(strings.TrimSpace(slug))
	}
	return repo == "ra8-firmware" || repo == "ra8-emulator" || repo == "ra8-ci" || strings.HasPrefix(repo, "ra8-")
}

func checkCatalogRFC0002Tasks(cat *catalog.Catalog) doctorCheck {
	if cat == nil {
		return doctorCheck{
			Name:   "catalog_rfc0002_tasks",
			Status: "WARN",
			Detail: "catalog missing RFC 0002 task(s): eil-harness-build, emu-cli-canary",
		}
	}
	const name = "catalog_rfc0002_tasks"
	required := []string{"eil-harness-build", "emu-cli-canary"}
	var present, missing []string
	for _, taskName := range required {
		if t, ok := cat.Task(taskName); ok && len(t.Steps) > 0 {
			present = append(present, fmt.Sprintf("%s (%d step)", taskName, len(t.Steps)))
		} else {
			missing = append(missing, taskName)
		}
	}
	if len(missing) > 0 {
		return doctorCheck{
			Name:   name,
			Status: "WARN",
			Detail: "catalog missing RFC 0002 task(s): " + strings.Join(missing, ", "),
		}
	}
	return doctorCheck{
		Name:   name,
		Status: "PASS",
		Detail: strings.Join(present, ", "),
	}
}

func checkMCPHealth(
	ctx context.Context,
	getenv func(string) string,
	explicitURL string,
	probeFn func(context.Context, *http.Client, string, time.Time) dashboard.MCPHealthOverview,
) doctorCheck {
	const name = "mcp_health"
	target := strings.TrimSpace(explicitURL)
	if target == "" {
		target = strings.TrimSpace(getenv("RA8_CI_MCP_HEALTH_URL"))
	}
	if target == "" {
		target = strings.TrimSpace(getenv("RA8_CI_DASHBOARD_MCP_URL"))
	}
	if target == "" {
		return doctorCheck{
			Name:   name,
			Status: "SKIP",
			Detail: "not configured (pass --mcp-url or set RA8_CI_MCP_HEALTH_URL to probe hosted MCP)",
		}
	}
	res := probeFn(ctx, nil, target, time.Now().UTC())
	if !res.Reachable {
		return doctorCheck{
			Name:   name,
			Status: "FAIL",
			Detail: fmt.Sprintf("%s unreachable: %s", res.BaseURL, res.ProbeError),
		}
	}
	if res.ForwardAuthDetected {
		return doctorCheck{
			Name:   name,
			Status: "FAIL",
			Detail: fmt.Sprintf("%s intercepted by ForwardAuth/HTML (%s)", res.BaseURL, strings.Join(res.Issues, "; ")),
		}
	}
	if !res.MCPAuthFailClosed {
		return doctorCheck{
			Name:   name,
			Status: "FAIL",
			Detail: fmt.Sprintf("%s did not fail closed on /mcp (%s)", res.BaseURL, strings.Join(res.Issues, "; ")),
		}
	}
	if !res.OAuthMetadataOK || !res.SSEHeadersOK {
		return doctorCheck{
			Name:   name,
			Status: "WARN",
			Detail: fmt.Sprintf("%s degraded (%dms): %s", res.BaseURL, res.LatencyMS, strings.Join(res.Issues, "; ")),
		}
	}
	return doctorCheck{
		Name:   name,
		Status: "PASS",
		Detail: fmt.Sprintf("%s healthy (%dms, oauth_resource=%s, sse_headers=ok)", res.BaseURL, res.LatencyMS, res.OAuthResource),
	}
}
