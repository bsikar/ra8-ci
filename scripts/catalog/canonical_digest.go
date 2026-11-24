// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// canonical_digest prints the SHA-256 of a manifest's canonical JSON form, the
// digest the engine pins a catalog under. The canonicalization mirrors the
// engine's catalog.CanonicalJSON: decode the document into generic values with
// exact number literals, re-encode it, and hash the result. It is standalone
// on purpose: the digest of a candidate manifest must be computable before any
// engine will accept the file, because the engine refuses a manifest whose
// digest does not match the pin it is given.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

func canonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := inspectJSONValue(dec); err != nil {
		return nil, err
	}
	if err := expectEOF(dec); err != nil {
		return nil, err
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func inspectJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			if err := inspectJSONValue(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := inspectJSONValue(dec); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	_, err = dec.Token()
	return err
}

func expectEOF(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected data after the JSON document")
		}
		return err
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: canonical_digest <manifest.json>\n")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "canonical_digest: %v\n", err)
		os.Exit(2)
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "canonical_digest: not valid JSON: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("%x\n", sha256.Sum256(canonical))
}
