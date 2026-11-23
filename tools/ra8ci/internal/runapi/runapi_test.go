package runapi

import (
	"bytes"
	"encoding/json"
	"testing"
)

// The bytes a client sent before the run API had one definition. Encoding the
// shared type must reproduce them exactly, so no deployed plane sees a change.
const goldenSubmit = `{"trigger":"cli","source":{"repo":"fixture-owner/ra8-firmware","branch":"main","commit":"0123456789abcdef0123456789abcdef01234567","snapshot_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"catalog_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","tasks":[{"key":"t1","name":"hil-run","args":null,"values":{"target":"ra8d2"},"depends_on_keys":null},{"key":"t2","name":"test-go","args":null,"depends_on_keys":["t1"]}]}`

func goldenRequest() SubmitRequest {
	return SubmitRequest{
		Trigger: "cli",
		Source: Source{Repository: "fixture-owner/ra8-firmware", Branch: "main",
			CommitSHA:      "0123456789abcdef0123456789abcdef01234567",
			SnapshotSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		CatalogDigest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Tasks: []Task{
			{Key: "t1", Name: "hil-run", Values: map[string]string{"target": "ra8d2"}},
			{Key: "t2", Name: "test-go", DependsOnKeys: []string{"t1"}},
		},
	}
}

func TestSubmitRequestEncodesTheBytesClientsAlreadySend(t *testing.T) {
	got, err := json.Marshal(goldenRequest())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != goldenSubmit {
		t.Fatalf("encoding changed:\n got %s\nwant %s", got, goldenSubmit)
	}
}

func TestSubmitRequestDecodesStrictlyAndRoundTrips(t *testing.T) {
	for _, parent := range []string{"", "11111111-1111-4111-8111-111111111111"} {
		in := goldenRequest()
		in.ParentRunID = parent
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var out SubmitRequest
		if err := dec.Decode(&out); err != nil {
			t.Fatalf("plane refused the client's body: %v", err)
		}
		again, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, again) {
			t.Fatalf("round trip changed the body:\n got %s\nwant %s", again, raw)
		}
		if out.ParentRunID != parent {
			t.Fatalf("parent_run_id = %q, want %q", out.ParentRunID, parent)
		}
	}
}

func TestReceiptKeepsThePlanesAnswerBytes(t *testing.T) {
	// The plane answered with map[string]any{"id":..., "state":...}, whose keys
	// encode sorted; the struct must keep that order.
	got, err := json.Marshal(Receipt{ID: "r1", State: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"id":"r1","state":"queued"}`; string(got) != want {
		t.Fatalf("got %s want %s", got, want)
	}
}
