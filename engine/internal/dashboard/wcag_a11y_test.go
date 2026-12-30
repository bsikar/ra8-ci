// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func fetchDashboardAsset(t *testing.T, path string) string {
	t.Helper()
	h, err := NewHandler(&fakeStoreReader{}, Config{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", path, rec.Code)
	}
	return rec.Body.String()
}

func parseHexRGB(t *testing.T, hex string) (float64, float64, float64) {
	t.Helper()
	s := strings.TrimPrefix(strings.TrimSpace(hex), "#")
	if len(s) != 6 {
		t.Fatalf("unsupported hex color %q", hex)
	}
	r, err := strconv.ParseUint(s[0:2], 16, 8)
	if err != nil {
		t.Fatalf("parse red %q: %v", hex, err)
	}
	g, err := strconv.ParseUint(s[2:4], 16, 8)
	if err != nil {
		t.Fatalf("parse green %q: %v", hex, err)
	}
	b, err := strconv.ParseUint(s[4:6], 16, 8)
	if err != nil {
		t.Fatalf("parse blue %q: %v", hex, err)
	}
	return float64(r) / 255.0, float64(g) / 255.0, float64(b) / 255.0
}

func srgbChannelLuminance(c float64) float64 {
	if c <= 0.03928 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func wcagContrastRatio(t *testing.T, fgHex, bgHex string) float64 {
	t.Helper()
	r1, g1, b1 := parseHexRGB(t, fgHex)
	r2, g2, b2 := parseHexRGB(t, bgHex)
	l1 := 0.2126*srgbChannelLuminance(r1) + 0.7152*srgbChannelLuminance(g1) + 0.0722*srgbChannelLuminance(b1)
	l2 := 0.2126*srgbChannelLuminance(r2) + 0.7152*srgbChannelLuminance(g2) + 0.0722*srgbChannelLuminance(b2)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func extractCSSVars(block string) map[string]string {
	re := regexp.MustCompile(`(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;`)
	vars := make(map[string]string)
	for _, m := range re.FindAllStringSubmatch(block, -1) {
		vars[m[1]] = m[2]
	}
	return vars
}

func extractFirstBlock(t *testing.T, css, header string) string {
	t.Helper()
	idx := strings.Index(css, header)
	if idx < 0 {
		t.Fatalf("CSS missing %q block", header)
	}
	start := strings.Index(css[idx:], "{")
	if start < 0 {
		t.Fatalf("CSS block %q missing opening brace", header)
	}
	pos := idx + start
	depth := 0
	for i := pos; i < len(css); i++ {
		switch css[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return css[pos : i+1]
			}
		}
	}
	t.Fatalf("CSS block %q unclosed", header)
	return ""
}

func TestDashboardWCAGContrastRatiosRA8CI542(t *testing.T) {
	appCSS := fetchDashboardAsset(t, "/app.css")
	telCSS := fetchDashboardAsset(t, "/telemetry.css")
	telJS := fetchDashboardAsset(t, "/telemetry.js")

	// Failing #6e7a8a must be completely removed from CSS and SVG text.
	for name, body := range map[string]string{
		"app.css":       appCSS,
		"telemetry.css": telCSS,
		"telemetry.js":  telJS,
	} {
		if strings.Contains(strings.ToLower(body), "#6e7a8a") {
			t.Errorf("%s still contains failing low-contrast color #6e7a8a", name)
		}
	}

	themes := []struct {
		name   string
		header string
	}{
		{"dark_default", ":root {"},
		{"light_mode", "@media (prefers-color-scheme: light) {"},
		{"high_contrast_dark", "@media (prefers-contrast: more) {"},
		{"high_contrast_light", "@media (prefers-color-scheme: light) and (prefers-contrast: more) {"},
	}

	surfaces := []string{"--bg", "--surface", "--surface-recessed", "--surface-hover"}
	textTokens := []string{"--text", "--text-secondary", "--text-muted"}

	for _, th := range themes {
		t.Run(th.name, func(t *testing.T) {
			block := extractFirstBlock(t, appCSS, th.header)
			vars := extractCSSVars(block)
			for _, fgKey := range textTokens {
				fg, ok := vars[fgKey]
				if !ok {
					t.Fatalf("theme %s missing %s", th.name, fgKey)
				}
				for _, bgKey := range surfaces {
					bg, ok := vars[bgKey]
					if !ok {
						t.Fatalf("theme %s missing %s", th.name, bgKey)
					}
					ratio := wcagContrastRatio(t, fg, bg)
					if ratio < 4.5 {
						t.Errorf("theme %s: %s (%s) on %s (%s) contrast = %.2f:1, want >= 4.5:1 (WCAG 2.1 AA)",
							th.name, fgKey, fg, bgKey, bg, ratio)
					}
				}
			}
		})
	}
}

func TestDashboardWCAGTypographyAndTargetsRA8CI542(t *testing.T) {
	appCSS := fetchDashboardAsset(t, "/app.css")
	telCSS := fetchDashboardAsset(t, "/telemetry.css")

	// Base font-size on html/body must be >= 14px.
	bodyBlock := extractFirstBlock(t, appCSS, "html,\nbody {")
	fontRe := regexp.MustCompile(`font-size:\s*([0-9]+(?:\.[0-9]+)?)px`)
	m := fontRe.FindStringSubmatch(bodyBlock)
	if len(m) != 2 {
		t.Fatal("app.css html/body block missing pixel font-size")
	}
	basePx, err := strconv.ParseFloat(m[1], 64)
	if err != nil || basePx < 14 {
		t.Errorf("base font-size = %q, want >= 14px", m[1])
	}

	// No microscopic (< 12px) text anywhere in app.css or telemetry.css.
	for name, css := range map[string]string{"app.css": appCSS, "telemetry.css": telCSS} {
		for _, match := range fontRe.FindAllStringSubmatch(css, -1) {
			px, err := strconv.ParseFloat(match[1], 64)
			if err != nil {
				t.Fatalf("%s invalid font-size %q", name, match[1])
			}
			if px < 12 {
				t.Errorf("%s contains microscopic font-size %gpx (< 12px)", name, px)
			}
		}
	}

	// Interactive targets must declare min-height >= 36px.
	minHRe := regexp.MustCompile(`min-height:\s*([0-9]+)px`)
	checks := []struct {
		file   string
		css    string
		header string
	}{
		{"app.css", appCSS, ".btn {"},
		{"app.css", appCSS, ".filter-tab {"},
		{"app.css", appCSS, ".search-input {"},
		{"telemetry.css", telCSS, ".telemetry-select {"},
	}
	for _, tc := range checks {
		blk := extractFirstBlock(t, tc.css, tc.header)
		mh := minHRe.FindStringSubmatch(blk)
		if len(mh) != 2 {
			t.Errorf("%s %s missing min-height", tc.file, tc.header)
			continue
		}
		px, _ := strconv.Atoi(mh[1])
		if px < 36 {
			t.Errorf("%s %s min-height = %dpx, want >= 36px", tc.file, tc.header, px)
		}
	}
}

func TestDashboardWCAGFocusAndPreferencesRA8CI542(t *testing.T) {
	html := fetchDashboardAsset(t, "/")
	appCSS := fetchDashboardAsset(t, "/app.css")
	telCSS := fetchDashboardAsset(t, "/telemetry.css")

	// Never suppress focus outlines with outline: none / outline: 0.
	outlineKillRe := regexp.MustCompile(`(?i)outline\s*:\s*(none|0)\b`)
	for name, css := range map[string]string{"app.css": appCSS, "telemetry.css": telCSS} {
		if outlineKillRe.MatchString(css) {
			t.Errorf("%s must not use outline: none or outline: 0", name)
		}
		if !strings.Contains(css, ":focus-visible") {
			t.Errorf("%s missing :focus-visible ring styling", name)
		}
	}

	// Media query support: reduced motion, light mode, high contrast, forced colors.
	for _, mq := range []string{
		"@media (prefers-reduced-motion: reduce)",
		"@media (prefers-color-scheme: light)",
		"@media (prefers-contrast: more)",
		"@media (forced-colors: active)",
	} {
		if !strings.Contains(appCSS, mq) {
			t.Errorf("app.css missing %q", mq)
		}
	}

	// Skip link & main landmark target.
	for _, want := range []string{
		`class="skip-link" href="#main-content"`,
		`<main id="main-content"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}
}

func TestDashboardWCAGTablistInPlaceReconcileRA8CI542(t *testing.T) {
	appJS := fetchDashboardAsset(t, "/app.js")

	// Must never clear/destroy filter pill containers on 5s refresh (steals focus).
	for _, forbidden := range []string{
		`clear(els.providerFilters)`,
		`clear(els.repoFilters)`,
	} {
		if strings.Contains(appJS, forbidden) {
			t.Errorf("app.js still calls %q, which destroys focused tabs on 5s refresh", forbidden)
		}
	}

	// Must reconcile tabs in place with roving tabindex and arrow/Home/End keys.
	for _, want := range []string{
		`reconcileTabList`,
		`attachTablistKeyboard`,
		`btn.tabIndex`,
		`"ArrowRight"`,
		`"ArrowLeft"`,
		`"Home"`,
		`"End"`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing tablist accessibility helper/behavior %q", want)
		}
	}
}

func TestDashboardWCAGSemanticsAndStatusRA8CI542(t *testing.T) {
	html := fetchDashboardAsset(t, "/")
	appCSS := fetchDashboardAsset(t, "/app.css")
	appJS := fetchDashboardAsset(t, "/app.js")
	telJS := fetchDashboardAsset(t, "/telemetry.js")

	// Header live status must include visible text label + role=status (not bare dot).
	for _, want := range []string{
		`id="live-status"`,
		`role="status"`,
		`id="live-status-text"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing accessible live status markup %q", want)
		}
	}

	// Distinct non-color shape indicators in CSS + sr-only helper.
	for _, want := range []string{
		`.sr-only {`,
		`.dot-ok::before`,
		`.dot-info::before`,
		`.dot-warn::before`,
		`.dot-danger::before`,
		`.dot-muted::before`,
	} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("app.css missing non-color status/a11y selector %q", want)
		}
	}

	// Every data table must include a <caption> and every <th> must specify scope="col".
	tableCount := strings.Count(html, `<table class="data-table">`)
	captionCount := strings.Count(html, `<caption class="sr-only">`)
	if tableCount == 0 || captionCount != tableCount {
		t.Errorf("index.html has %d data tables but %d <caption class=\"sr-only\"> elements", tableCount, captionCount)
	}
	thRe := regexp.MustCompile(`<th\b[^>]*>`)
	thMatches := thRe.FindAllString(html, -1)
	if len(thMatches) == 0 {
		t.Fatal("index.html has no <th> elements")
	}
	for _, th := range thMatches {
		if !strings.Contains(th, `scope="col"`) {
			t.Errorf("index.html table header %q missing scope=\"col\"", th)
		}
	}

	// Progress bars and alerts in app.js & telemetry.js must carry ARIA semantics.
	for _, want := range []string{
		`setAttribute("role", "progressbar")`,
		`setAttribute("aria-valuenow"`,
		`setAttribute("aria-valuemin", "0")`,
		`setAttribute("aria-valuemax", "100")`,
		`providerStatusMeta`,
		`setLiveStatus`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing ARIA/status indicator %q", want)
		}
	}

	for _, want := range []string{
		`setAttribute("role", "progressbar")`,
		`setAttribute("aria-valuenow"`,
		`setAttribute("role", "alert")`,
		`CRITICAL`,
		`WARNING`,
	} {
		if !strings.Contains(telJS, want) {
			t.Errorf("telemetry.js missing ARIA/alert indicator %q", want)
		}
	}
}

func TestDashboardWCAGAccessibleSVGsRA8CI542(t *testing.T) {
	html := fetchDashboardAsset(t, "/")
	telJS := fetchDashboardAsset(t, "/telemetry.js")

	// All 5 telemetry SVG charts must declare role="img".
	svgRe := regexp.MustCompile(`<svg\b[^>]*class="telemetry-chart-svg"[^>]*>`)
	svgs := svgRe.FindAllString(html, -1)
	if len(svgs) != 5 {
		t.Fatalf("index.html has %d telemetry SVGs, want 5", len(svgs))
	}
	for _, s := range svgs {
		if !strings.Contains(s, `role="img"`) {
			t.Errorf("telemetry SVG %q missing role=\"img\"", s)
		}
	}

	// Multi-series & bar SVGs must include <title>, <desc>, aria-labelledby,
	// stroke-dasharray, distinct marker shapes, and SVG <pattern>.
	for _, want := range []string{
		`setSvgA11yMetadata`,
		`aria-labelledby`,
		`svgEl("title"`,
		`svgEl("desc"`,
		`"stroke-dasharray"`,
		`"diamond"`,
		`"square"`,
		`"triangle"`,
		`svgEl("pattern"`,
	} {
		if !strings.Contains(telJS, want) {
			t.Errorf("telemetry.js missing accessible SVG feature %q", want)
		}
	}
}
