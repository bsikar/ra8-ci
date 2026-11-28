// SPDX-License-Identifier: MIT

package server

import "testing"

func TestHILSubmissionRequiresOneDirectArtifactProducer(t *testing.T) {
	const producer = "compile-board"
	names := map[string]string{
		"job-a": producer, "job-b": producer, producer: "other-task", "verify": "verify-ci",
	}
	for _, tt := range []struct {
		name string
		deps []string
		want bool
	}{
		{"producer has a run-local key", []string{"job-a", "verify"}, true},
		{"producer omitted", []string{"verify"}, false},
		{"unrelated task key resembles the producer name", []string{producer}, false},
		{"two matching producers", []string{"job-a", "job-b"}, false},
		{"repeated producer key", []string{"job-a", "job-a"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasUniqueArtifactProducer(tt.deps, names, producer); got != tt.want {
				t.Fatalf("hasUniqueArtifactProducer(%v) = %v, want %v", tt.deps, got, tt.want)
			}
		})
	}
}
