package store

import (
	"strings"
	"testing"
)

func TestWorkerSourcePolicyUsesExactRepositoryAndCommit(t *testing.T) {
	firmware, emulator := strings.Repeat("a", 40), strings.Repeat("b", 40)
	pins := map[string][]string{"example/firmware": {firmware}, "example/emulator": {emulator}}
	policy, err := NewWorkerSourcePolicy(emulator, pins)
	if err != nil {
		t.Fatal(err)
	}
	pins["example/emulator"][0] = firmware
	for _, tc := range []struct {
		repository, commit string
		want               bool
	}{
		{"example/firmware", firmware, true},
		{"example/emulator", emulator, true},
		{"example/firmware", emulator, false},
		{"example/emulator", firmware, false},
		{"example/other", emulator, false},
	} {
		if got := policy.allows(tc.repository, tc.commit); got != tc.want {
			t.Errorf("source allowed for %s at %s = %t, want %t", tc.repository, tc.commit, got, tc.want)
		}
	}
	legacy, err := NewWorkerSourcePolicy(firmware, nil)
	if err != nil || !legacy.allows("example/other", firmware) || legacy.allows("example/other", emulator) {
		t.Fatalf("legacy pin did not retain its original behavior: %v", err)
	}
	disabled, err := NewWorkerSourcePolicy(firmware, map[string][]string{})
	if err != nil || disabled.Enabled() || disabled.allows("example/firmware", firmware) {
		t.Fatalf("explicit empty policy must disable worker claims: %v", err)
	}
}
