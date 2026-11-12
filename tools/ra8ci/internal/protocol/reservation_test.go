// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const sampleReservationID = "01994d50-1234-7abc-8abc-0123456789ad"

func invalidReservationIDs() map[string]string {
	return map[string]string{
		"whitespace only":          " ",
		"short uuid":               sampleReservationID[:35],
		"trailing character":       sampleReservationID + "0",
		"uppercase hex":            strings.ToUpper(sampleReservationID),
		"version four uuid":        "01994d50-1234-4abc-8abc-0123456789ad",
		"non-rfc4122 variant":      "01994d50-1234-7abc-0abc-0123456789ad",
		"shell metacharacter text": "01994d50-1234-7abc-8abc-0123456789a;",
	}
}

func TestClaimRequestReservationValidation(t *testing.T) {
	unbound := ClaimRequest{SchemaVersion: Version, HostFacts: sampleFacts(), PollWaitMS: 0}
	if err := unbound.Validate(); err != nil {
		t.Fatalf("unbound claim was refused: %v", err)
	}
	rawUnbound, err := json.Marshal(unbound)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawUnbound), "reservation_id") {
		t.Fatalf("unbound claim encoded reservation_id: %s", rawUnbound)
	}

	bound := unbound
	bound.ReservationID = sampleReservationID
	if err := bound.Validate(); err != nil {
		t.Fatalf("reservation-bound claim was refused: %v", err)
	}
	rawBound, err := json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ClaimRequest
	if err := DecodeStrict(bytes.NewReader(rawBound), &decoded); err != nil {
		t.Fatalf("strict decode of bound claim failed: %v", err)
	}
	if decoded.ReservationID != sampleReservationID {
		t.Fatalf("decoded reservation_id = %q, want %q", decoded.ReservationID, sampleReservationID)
	}

	for name, bad := range invalidReservationIDs() {
		candidate := unbound
		candidate.ReservationID = bad
		if !errors.Is(candidate.Validate(), ErrInvalid) {
			t.Fatalf("%s (%q) was accepted on ClaimRequest", name, bad)
		}
	}
}

func TestAssignmentReservationValidation(t *testing.T) {
	unbound := sampleAssignment()
	if err := unbound.Validate(); err != nil {
		t.Fatalf("unbound assignment was refused: %v", err)
	}
	rawUnbound, err := json.Marshal(unbound)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawUnbound), "reservation_id") {
		t.Fatalf("unbound assignment encoded reservation_id: %s", rawUnbound)
	}

	bound := sampleAssignment()
	bound.ReservationID = sampleReservationID
	if err := bound.Validate(); err != nil {
		t.Fatalf("reservation-bound assignment was refused: %v", err)
	}
	rawBound, err := json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Assignment
	if err := DecodeStrict(bytes.NewReader(rawBound), &decoded); err != nil {
		t.Fatalf("strict decode of bound assignment failed: %v", err)
	}
	if decoded.ReservationID != sampleReservationID {
		t.Fatalf("decoded reservation_id = %q, want %q", decoded.ReservationID, sampleReservationID)
	}

	for name, bad := range invalidReservationIDs() {
		candidate := sampleAssignment()
		candidate.ReservationID = bad
		if !errors.Is(candidate.Validate(), ErrInvalid) {
			t.Fatalf("%s (%q) was accepted on Assignment", name, bad)
		}
	}
}
