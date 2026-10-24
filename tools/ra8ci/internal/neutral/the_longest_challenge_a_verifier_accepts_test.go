package neutral

import (
	"errors"
	"testing"
	"time"
)

// The challenge-lifetime bound is held at its value and refused one
// nanosecond past it. The challenge is the valid fixture with only its expiry
// moved, and "now" sits inside both lifetimes.
func TestAChallengeAtItsLifetimeBoundIsValidAndOnePastIsNot(t *testing.T) {
	challenge := challengeFixture()
	challenge.IssuedAt = testNow.Add(-time.Second)
	challenge.ExpiresAt = challenge.IssuedAt.Add(maxChallengeAge)
	if err := validateChallenge(challenge, testNow); err != nil {
		t.Fatalf("challenge living %s refused: %v", maxChallengeAge, err)
	}
	challenge.ExpiresAt = challenge.IssuedAt.Add(maxChallengeAge + time.Nanosecond)
	if err := validateChallenge(challenge, testNow); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("challenge living %s: %v", maxChallengeAge+time.Nanosecond, err)
	}
}
