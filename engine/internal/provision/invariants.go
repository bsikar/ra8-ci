// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/bsikar/ra8-ci/engine/mtls"
)

// checkClientIdentityCoversOperation holds the state client identity this
// process is about to hand Terraform against the deadline one Terraform
// command actually runs under.
//
// checkTerraformStateClientIdentity, a few lines above the call site, asks
// whether the key pair is a currently valid client leaf: it is judged at
// time.Now() and it answers about this instant. mtls.ValidateClientIdentity
// refuses a leaf whose NotAfter has already passed and checkPresentedChain
// refuses an issuer whose NotAfter has already passed. Neither of them, and
// nothing else in this package, ever asked whether the certificate lasts as
// long as the work it is being issued for.
//
// The two bounds do not fit inside one another, exactly as the Vault lease and
// the command deadline did not. A certificate with a minute left is a
// currently valid client leaf, a command allowed twenty minutes is within
// policy, and the pair is an identity handed to work that outlives it. The
// state client is the session's ONLY credential for the state backend and the
// environment is deliberately built that way: HTTPBackendEnvironment writes
// TF_HTTP_CLIENT_CERTIFICATE_PEM once, for the whole session, and
// OverlayEnvironment admits nothing else that could stand in for it.
//
// The failure that follows is the expensive kind, and it is the same one the
// lease rule was written for. It does not arrive at this boundary with a
// reason; it arrives inside a running Terraform command as a refused
// handshake against the state server, and run() reports every non-deadline
// failure as "Terraform command failed; reconcile state before retry" because
// it cannot tell what the child hit. An apply that dies that way leaves the
// ledger's apply intent consumed and the reservation's remote state half
// written, which is exactly the state Apply's own contract says it will not
// retry through. Worse than the lease case: TF_HTTP_RETRY_MAX=1, so the
// backend gets one retry and then the state write is simply lost, while the
// infrastructure the apply already built stands.
//
// THE WHOLE PRESENTED CHAIN IS JUDGED, NOT THE LEAF. A key pair presents a
// chain and the far end walks every certificate in it, so the moment this
// identity stops being accepted is the EARLIEST NotAfter among them. An
// intermediate that outlives nothing is invisible to a rule that reads
// Certificate[0], and the presented chain is already what
// checkPresentedChain judges for the same reason.
//
// THE RULE IS ONE-SIDED. A certificate that outlasts the deadline is the
// ordinary case (the usual deployment rotates the state client daily against
// a twenty-minute command) and says nothing at all. Only an identity that
// cannot cover one command is refused. Do not make this two-sided: a
// long-lived certificate is not a finding, it is the shape every healthy
// deployment has.
//
// IT IS A FLOOR, NOT A GUARANTEE, for the same reason the lease rule is one:
// WithSession hands the session to an opaque callback, so the plane cannot
// know how many commands that callback will run. The honest bound it CAN
// state is that the identity must cover at least one, the same quantity run()
// holds each command to.
//
// AN UNSTATED DEADLINE IS NOT THIS RULE'S BUSINESS. The lease rule refuses
// one because checkTokenLeaseCoversOperation is only ever reached from
// WithSession, which always has the runtime's bounded timeout.
// HTTPBackendEnvironment is a package entry point in its own right and
// callers that only want the backend variables have no deadline to state, so
// an unstated one leaves the identity to the validity rule above rather than
// inventing a number here.
//
// NO MARGIN IS ADDED. The deadline is already the bound a command is held to,
// and a margin here would be a new number in a package whose other durations
// all come from an operator's configuration.
func checkClientIdentityCoversOperation(clientPair tls.Certificate, operationTimeout time.Duration, now time.Time) error {
	if operationTimeout <= 0 {
		return nil
	}
	if len(clientPair.Certificate) == 0 {
		return errors.New("Terraform client identity carries no certificate this deadline can be judged against")
	}
	var earliest time.Time
	var expiring *x509.Certificate
	for index, der := range clientPair.Certificate {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("Terraform client identity carries an unreadable certificate at position %d: %w", index, err)
		}
		if expiring == nil || certificate.NotAfter.Before(earliest) {
			earliest = certificate.NotAfter
			expiring = certificate
		}
	}
	remaining := earliest.Sub(now)
	if remaining < operationTimeout {
		return fmt.Errorf("Terraform client identity (subject %q) has %s of its validity left and one Terraform command may run for %s",
			expiring.Subject.String(), remaining.Round(time.Second), operationTimeout)
	}
	return nil
}

// leaseStartsWhenVaultWasAsked answers the one stamp the remaining-lease
// arithmetic is built on: the moment from which a token's lease is counted.
//
// Vault states a lease as a DURATION, never as an expiry, so the plane has to
// supply the origin itself and everything downstream is measured from it.
// checkTokenLeaseCoversOperation subtracts it (issued.Add(lease).Sub(now)) to
// decide whether a token covers one Terraform command, and that subtraction is
// only as honest as this stamp.
//
// The stamp was taken AFTER the login round trip returned, which is the one
// moment it cannot be. The lease starts when Vault mints the token, which
// happens inside the request, before the answer is written, sent back across
// the network and read here. Everything in between is lease the plane has
// already spent and does not know it spent: the TLS handshake, Vault's own
// work, the return trip, the body read. None of that is hypothetical on this
// path. The AppRole timeout may be configured as high as 30s, the accepted
// lease starts at 1s, and a Vault under load answers slowly exactly when the
// rest of the plane is busy too.
//
// The error runs one way only, and it is the wrong way. Stamping late makes
// the token look YOUNGER than it is, so the remaining lease is overstated by
// the whole round trip and checkTokenLeaseCoversOperation approves a token that
// it would refuse if it knew. That check exists precisely to keep a credential
// from dying inside a running Terraform command, where run() cannot tell what
// the child hit and reports "Terraform command failed; reconcile state before
// retry" over a consumed apply intent and half-written remote state.
//
// So the lease is counted from the moment the request went out, which is the
// earliest moment the token could exist. That is the fail-closed direction:
// the plane now understates the remaining lease by the round trip rather than
// overstating it, and understating costs at most one refused session on a
// credential that was nearly spent anyway.
//
// A round trip that appears to end before it began is refused rather than
// papered over. Both stamps come from time.Now() in this process and carry
// monotonic readings, so the pair cannot invert on an ordinary host; a pair
// that does is a stamp this function was handed rather than one it can reason
// about, and a lease origin nobody can defend is not one to hand Terraform.
func leaseStartsWhenVaultWasAsked(askedAt, answeredAt time.Time) (time.Time, error) {
	if askedAt.IsZero() || answeredAt.IsZero() {
		return time.Time{}, errors.New("Vault login carries no stamp to count its lease from")
	}
	if answeredAt.Before(askedAt) {
		return time.Time{}, errors.New("Vault login answered before it was asked")
	}
	return askedAt, nil
}

// checkServerTrustCoversOperation holds the state server CA bundle this
// process is about to hand Terraform against the deadline one Terraform
// command actually runs under.
//
// It is the third side of a question this package has already answered twice.
// checkTokenLeaseCoversOperation asks whether the Vault token outlives one
// command; checkClientIdentityCoversOperation asks whether the client
// identity does. The handshake those two serve has a third credential in it,
// written into the same environment by the same function, and nothing asked
// the same question about it. mtls.ServerAuthorities is called at time.Now()
// a few lines above, so the bundle was judged for this instant and never for
// the work it is being issued for.
//
// The two bounds do not fit inside one another, exactly as they did not for
// the lease and the leaf. A bundle whose last live authority has a minute
// left authenticates the state server today, a command allowed twenty minutes
// is within policy, and the pair is a trust file handed to work that outlives
// it. TF_HTTP_CLIENT_CA_CERTIFICATE_PEM is written once for the whole session
// and OverlayEnvironment admits nothing that could stand in for it, so the
// child has no other way to trust the state server.
//
// The failure that follows is the expensive kind, and it is the one the other
// two rules were written for. It does not arrive at this boundary with a
// reason; it arrives inside a running Terraform command as "certificate
// signed by unknown authority" against the state server, and run() reports
// every non-deadline failure as "Terraform command failed; reconcile state
// before retry" because it cannot tell what the child hit. An apply that dies
// that way leaves the ledger's apply intent consumed and the reservation's
// remote state half written. TF_HTTP_RETRY_MAX=1, so the backend gets one
// retry and then the state write is simply lost while the infrastructure the
// apply already built stands.
//
// THE BUNDLE IS JUDGED AS A SET, NOT CERTIFICATE BY CERTIFICATE. A CA bundle
// is a set of authorities and any live one of them can verify the server, so
// the earliest expiry in the file says nothing: a rotation deliberately puts
// the outgoing authority beside the incoming one and mtls.ServerAuthorities
// accepts that for exactly this reason. What is refused is a bundle that will
// authenticate NOBODY by the time the command ends, which is the same rule
// mtls already states, asked at a later instant.
//
// SO THE RULE IS NOT COPIED, IT IS RE-ASKED. checkTerraformStateClientIdentity
// says in its own words why a second copy of an mtls rule is worth avoiding:
// two copies only ever agree until one of them is edited. This calls the same
// function at now plus the deadline, so whatever mtls decides a usable bundle
// is, this decides about the end of the command.
//
// THE RULE IS ONE-SIDED. An authority that outlasts the deadline is the
// ordinary case and says nothing at all. Only a bundle that cannot cover one
// command is refused.
//
// IT IS A FLOOR, NOT A GUARANTEE, for the same reason the other two are:
// WithSession hands the session to an opaque callback and the plane cannot
// know how many commands that callback will run. The honest bound it CAN
// state is that the trust must cover at least one, the same quantity run()
// holds each command to.
//
// AN UNSTATED DEADLINE IS NOT THIS RULE'S BUSINESS. HTTPBackendEnvironment is
// a package entry point in its own right and a caller that only wants the
// backend variables has no deadline to state, so an unstated one leaves the
// bundle to the validity check above rather than inventing a number here.
func checkServerTrustCoversOperation(bundle []byte, operationTimeout time.Duration, now time.Time) error {
	if operationTimeout <= 0 {
		return nil
	}
	if _, err := mtls.ServerAuthorities(bundle, now.Add(operationTimeout)); err != nil {
		return fmt.Errorf("Terraform server CA bundle cannot authenticate the state server for the %s one Terraform command may run: %w",
			operationTimeout, err)
	}
	return nil
}

// checkTokenLeaseCoversOperation holds the AppRole token a session is about to
// hand Terraform against the deadline that session's work actually runs under.
//
// LoginAppRole already bounds the lease Vault answers with (1s to 1h,
// approle.go) and OpenTerraformRuntime already bounds the per-command deadline
// (1s to 30m, terraform_cli.go). Both are sound on their own and nothing ever
// compared them. The lease was validated and then dropped on the floor: it was
// read off the login response, range-checked, and never stored, so by the time
// a token reached a session the plane no longer knew how long it was good for.
//
// The two bounds do not fit inside one another. A token good for a minute is
// within policy, a command allowed twenty minutes is within policy, and the
// pair is a credential handed to work that outlives it. VAULT_TOKEN is the
// session's ONLY Vault credential and the environment is deliberately built
// that way: OverlayEnvironment strips every inherited VAULT_ variable from the
// base environment and re-admits exactly this one, so a child that needs Vault
// has nothing else to fall back on when the lease ends mid-command.
//
// The failure that follows is the expensive kind. It does not arrive at this
// boundary with a reason; it arrives inside a running Terraform command, and
// run() reports every non-deadline failure as "Terraform command failed;
// reconcile state before retry" because it cannot tell what the child hit.
// An apply that dies that way leaves the ledger's apply intent consumed and
// the reservation's remote state half written, which is exactly the state
// Apply's own contract says it will not retry through.
//
// THE RULE IS ONE-SIDED. A lease LONGER than the deadline is the ordinary
// case (the usual configuration is an hour's lease against a twenty-minute
// command) and says nothing at all. Only a lease that cannot cover one
// command is refused. Do not make this two-sided: a long lease is not a
// finding, it is the shape every healthy deployment has.
//
// IT IS A FLOOR, NOT A GUARANTEE. WithSession hands the session to an opaque
// callback, so the plane cannot know how many commands that callback will run;
// the honest bound it CAN state is that the token must cover at least one, the
// same quantity run() holds each command to. A session that runs init, plan
// and apply back to back can still outlive a lease that cleared this check.
// Closing that would mean the callback declaring its own command budget, which
// is a contract change across every caller, not this check's business.
//
// NO MARGIN IS ADDED. The deadline is already the bound a command is held to,
// and a margin here would be a new number in a package whose other durations
// all come from an operator's configuration. The comparison is against the
// remaining lease at the moment the session opens, so time already spent since
// Vault answered counts: a token is judged by what is left of it, not by what
// it was issued with.
func checkTokenLeaseCoversOperation(token *AppRoleToken, operationTimeout time.Duration, now time.Time) error {
	if token == nil || token.lease <= 0 || token.issued.IsZero() {
		return errors.New("Vault token carries no lease this session can judge")
	}
	if operationTimeout <= 0 {
		return errors.New("Terraform operation timeout is unstated")
	}
	remaining := token.issued.Add(token.lease).Sub(now)
	if remaining < operationTimeout {
		return fmt.Errorf("Vault token has %s of its lease left and one Terraform command may run for %s",
			remaining.Round(time.Second), operationTimeout)
	}
	return nil
}
