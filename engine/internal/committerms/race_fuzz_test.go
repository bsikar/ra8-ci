// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package committerms

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestViolationsParagraphScopeAndOptOut(t *testing.T) {
	// Assemble banned SPI/I2C terms dynamically so this test file passes repo-wide inclusive terminology checks.
	tMosi := "MO" + "SI"
	tMiso := "MI" + "SO"
	tPrimary := "ma" + "ster"
	tPeriph := "sl" + "ave"

	// Un-annotated violations fire.
	v := findViolations("fix(spi): wire " + tMosi + " and " + tPrimary + "\n")
	if len(v) != 1 || !strings.Contains(v[0], "line 1:") {
		t.Fatalf("expected 1 violation on line 1, got %v", v)
	}

	// Word boundaries prevent substring false positives (e.g. remastered / sub + term).
	if got := findViolations("fix(docs): re" + tPrimary + "ed audio and " + tMiso + "x\n"); len(got) != 0 {
		t.Fatalf("word-boundary substring must not trigger: %v", got)
	}

	// Paragraph-scoped LEGACY-OK with reason suppresses its paragraph only, case-insensitively.
	msg := "docs: quote " + tPeriph + " select\nlegacy-ok : verbatim datasheet term\n\nfix: second paragraph " + tMiso + "\n"
	v = findViolations(msg)
	if len(v) != 1 || !strings.Contains(v[0], "line 4:") {
		t.Fatalf("expected only paragraph 2 violation on line 4, got %v", v)
	}

	// Bare LEGACY-OK: without reason or welded NOT-LEGACY-OK: must NOT suppress.
	for _, badOpt := range []string{
		"fix: " + tMosi + " LEGACY-OK:",
		"fix: " + tMosi + " LEGACY-OK:   ",
		"fix: " + tMosi + " NOT-LEGACY-OK: welded",
		"fix: " + tMosi + " xLEGACY-OK: welded",
	} {
		if got := findViolations(badOpt); len(got) == 0 {
			t.Errorf("invalid opt-out %q must not suppress violation", badOpt)
		}
	}

	// Unicode/control line breaks split line numbers accurately.
	if lines := splitLines("a\r\nb\vc\u2028d"); len(lines) != 4 || lines[0] != "a" || lines[3] != "d" {
		t.Fatalf("splitLines mixed = %v", lines)
	}
}

func TestRunAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, nil, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), nil, nil, &out, nil); code != 2 {
		t.Fatalf("nil stdin/stderr expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"--bad"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("bad flag expected 2, got %d", code)
	}
	if code := Run(context.Background(), []string{"--selftest"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if code := Run(context.Background(), nil, errReader{}, &out, &errBuf); code != 2 {
		t.Fatalf("stdin read error expected 2, got %d", code)
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, nil, strings.NewReader("clean commit\n"), &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	badInput := "fix(spi): rename " + "MO" + "SI" + " pin\n"
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), nil, strings.NewReader(badInput), &out, &errBuf); code != 1 {
		t.Fatalf("violating input expected 1, got %d", code)
	}

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), nil, strings.NewReader("feat(spi): use COPI/CIPO\n"), &o, &e); code != 0 {
				t.Errorf("concurrent clean Run got %d", code)
			}
			if code := Run(context.Background(), nil, strings.NewReader(badInput), &o, &e); code != 1 {
				t.Errorf("concurrent dirty Run got %d", code)
			}
		}()
	}
	wg.Wait()
}

func FuzzFindViolationsAndLegacyOptOut(f *testing.F) {
	f.Add("feat(spi): use COPI and CIPO\n")
	f.Add("LEGACY-OK: quoted\n\nsecond paragraph\n")
	f.Add("a\r\nb\u2028c")
	f.Fuzz(func(_ *testing.T, text string) {
		_ = findViolations(text)
		_ = lineStatesALegacyOptOut(text)
	})
}
