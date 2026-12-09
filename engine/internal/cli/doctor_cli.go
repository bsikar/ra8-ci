// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"strings"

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

func doctorCommand(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return usageError("doctor takes no positional arguments")
	}
	report := buildDoctorReport(exec.LookPath)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "ra8-ci:", err)
			return 1
		}
	} else {
		for _, chk := range report.Checks {
			fmt.Fprintf(stdout, "[%-4s] %-18s %s\n", chk.Status, chk.Name, chk.Detail)
		}
	}
	if !report.OK {
		return 1
	}
	return 0
}

func buildDoctorReport(lookPath func(string) (string, error)) doctorReport {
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

	return report
}
