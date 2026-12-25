// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package stubcryptoguard

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func writeStubTU(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func TestRunCheckFileGuardArmsAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("extra arg expected 2, got %d", code)
	}

	// --selftest passes cleanly.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Build a valid temp root with all 6 reviewed stub TUs properly guarded (including nested #ifdef and #elif fail-closed).
	root := t.TempDir()
	for i, item := range stubTranslationUnits {
		body := "#if defined(RA8_INSECURE_STUB_CRYPTO) || defined(RA8_OFF_TARGET)\n" +
			"#ifdef EXTRA_DEBUG\nstatic int dbg = 1;\n#endif\n" +
			"static int " + item.token + ";\n" +
			"#elif defined(RA8_STRICT_BUILD)\n" +
			"#error strict build forbids stub crypto\n" +
			"#else\n" +
			"return k_ra8_err_unsupported;\n" +
			"#endif\n"
		if i == 0 {
			body = "// header comment\n" + body
		}
		writeStubTU(t, root, item.path, body)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 0 {
		t.Fatalf("all valid TUs expected 0, got %d (out=%s)", code, out.String())
	}

	// Concurrent valid Runs under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, nil, &o, &e); code != 0 {
				t.Errorf("concurrent Run got %d: %s", code, o.String())
			}
		}()
	}
	wg.Wait()

	// Cancelled context returns 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, nil, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// Failure cases in checkFile:
	// 1. Missing file
	if probs := checkFile("libs/missing.c", "tok", root); len(probs) == 0 {
		t.Fatalf("missing file must report problem")
	}
	// 2. Invalid UTF-8
	writeStubTU(t, root, "libs/badutf8.c", string([]byte{0xff, 0xfe}))
	if probs := checkFile("libs/badutf8.c", "tok", root); len(probs) == 0 || !strings.Contains(probs[0], "UTF-8") {
		t.Fatalf("invalid UTF-8 expected problem, got %v", probs)
	}
	// 3. Missing guard / unclosed guard
	writeStubTU(t, root, "libs/noguard.c", "int tok;\n")
	if probs := checkFile("libs/noguard.c", "tok", root); len(probs) == 0 || !strings.Contains(probs[0], "missing the stub-crypto guard") {
		t.Fatalf("missing guard expected problem, got %v", probs)
	}
	// 4. Production #elif arm returning k_ra8_ok (even though final #else fails closed!)
	badElif := "#if defined(RA8_INSECURE_STUB_CRYPTO) || defined(RA8_OFF_TARGET)\n" +
		"int tok;\n" +
		"#elif defined(RA8_CUSTOM)\n" +
		"return k_ra8_ok;\n" +
		"#else\n" +
		"#error nope\n" +
		"#endif\n"
	writeStubTU(t, root, "libs/badelif.c", badElif)
	if probs := checkFile("libs/badelif.c", "tok", root); len(probs) == 0 || !strings.Contains(probs[0], "not fail-closed") {
		t.Fatalf("non-fail-closed #elif arm must be caught, got %v", probs)
	}
	// 5. Missing token inside guard + escaped token outside guard -> Run returns 1.
	badTU := "#if defined(RA8_INSECURE_STUB_CRYPTO) || defined(RA8_OFF_TARGET)\n" +
		"int other;\n" +
		"#else\n" +
		"return k_ra8_err_unsupported;\n" +
		"#endif\n" +
		"int " + stubTranslationUnits[0].token + ";\n"
	writeStubTU(t, root, stubTranslationUnits[0].path, badTU)
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 1 {
		t.Fatalf("escaped stub token expected 1, got %d (out=%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "not found inside") || !strings.Contains(out.String(), "OUTSIDE") {
		t.Fatalf("expected both inside-missing and OUTSIDE messages, got: %s", out.String())
	}

	// armStarts boundary checks.
	if got := armStarts([]string{"a"}, -1, 1); got != nil {
		t.Fatalf("negative insecureEnd must return nil")
	}
	if got := armStarts([]string{"a"}, 1, 1); got != nil {
		t.Fatalf("empty range must return nil")
	}
}

func FuzzGuardRegionAndArms(f *testing.F) {
	f.Add("#if defined(RA8_INSECURE_STUB_CRYPTO) || defined(RA8_OFF_TARGET)\nint tok;\n#elif FOO\n#error x\n#else\nreturn k_ra8_err_x;\n#endif\n")
	f.Add("#if 0\n#endif\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, body string) {
		lines := strings.Split(body, "\n")
		ifIdx, inEnd, endIdx, ok := guardRegion(lines)
		if !ok {
			return
		}
		if ifIdx < 0 || inEnd <= ifIdx || endIdx <= inEnd || endIdx >= len(lines) {
			t.Fatalf("invalid guard indices: if=%d inEnd=%d end=%d len=%d", ifIdx, inEnd, endIdx, len(lines))
		}
		starts := armStarts(lines, inEnd, endIdx)
		if len(starts) == 0 || starts[0] != inEnd {
			t.Fatalf("invalid armStarts: %v (inEnd=%d)", starts, inEnd)
		}
		for k, s := range starts {
			stop := endIdx
			if k+1 < len(starts) {
				stop = starts[k+1]
			}
			if s < inEnd || stop <= s || stop > endIdx {
				t.Fatalf("invalid arm slice [%d:%d] within [%d,%d]", s, stop, inEnd, endIdx)
			}
			_ = armFailsClosed(lines[s+1 : stop])
		}
	})
}
