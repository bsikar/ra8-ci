// Package runapi holds the run API's wire messages. The plane
// (internal/server) decodes them and its client (internal/runclient) encodes
// them, from this one definition, so a field renamed on one side fails to
// compile on the other instead of failing at runtime.
package runapi

// Source identifies the exact repository revision and clean snapshot to execute.
type Source struct {
	Repository     string `json:"repo"`
	Branch         string `json:"branch"`
	CommitSHA      string `json:"commit"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
}

// Task requests one catalog task and its dependencies within a run.
//
// Values carries the task's arguments BY NAME. Args is the older field and
// must stay empty: the plane derives argv itself, from these names and the
// reviewed schema it already holds, under the catalog digest both sides have
// agreed on. A submitter therefore cannot state an argv element, which means
// it cannot state one that no binding of a reviewed argument could produce.
type Task struct {
	Key           string            `json:"key"`
	Name          string            `json:"name"`
	Args          []string          `json:"args"`
	Values        map[string]string `json:"values,omitempty"`
	DependsOnKeys []string          `json:"depends_on_keys"`
	ReservationID string            `json:"reservation_id,omitempty"`
}

// SubmitRequest is the immutable, idempotent run admission payload
// (POST /v1/runs). ParentRunID names the run this one continues, if any.
type SubmitRequest struct {
	Trigger       string `json:"trigger"`
	Source        Source `json:"source"`
	CatalogDigest string `json:"catalog_digest"`
	Tasks         []Task `json:"tasks"`
	ParentRunID   string `json:"parent_run_id,omitempty"`
}

// Receipt is the plane's answer to a submission: the newly admitted or
// idempotently replayed run.
type Receipt struct {
	ID    string `json:"id"`
	State string `json:"state"`
}
