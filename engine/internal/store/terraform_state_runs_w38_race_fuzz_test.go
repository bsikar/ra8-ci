// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type fakeRowW38 struct {
	scanFn func(dest ...any) error
}

func (r fakeRowW38) Scan(dest ...any) error {
	if r.scanFn == nil {
		return pgx.ErrNoRows
	}
	return r.scanFn(dest...)
}

type fakeRowsW38 struct {
	rows   []func(dest ...any) error
	idx    int
	err    error
	closed bool
}

func (r *fakeRowsW38) Close()                                       { r.closed = true }
func (r *fakeRowsW38) Err() error                                   { return r.err }
func (r *fakeRowsW38) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *fakeRowsW38) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeRowsW38) Values() ([]any, error)                       { return nil, nil }
func (r *fakeRowsW38) RawValues() [][]byte                          { return nil }
func (r *fakeRowsW38) Conn() *pgx.Conn                              { return nil }
func (r *fakeRowsW38) TypeMap() *pgtype.Map                         { return nil }
func (r *fakeRowsW38) Next() bool {
	if r.closed || r.idx >= len(r.rows) {
		r.closed = true
		return false
	}
	r.idx++
	return true
}
func (r *fakeRowsW38) Scan(dest ...any) error {
	if r.idx <= 0 || r.idx > len(r.rows) {
		return errors.New("scan outside row bounds")
	}
	return r.rows[r.idx-1](dest...)
}

type fakeTxCallW38 struct {
	sql  string
	args []any
}

type fakeTxW38 struct {
	mu          sync.Mutex
	execCalls   []fakeTxCallW38
	queryCalls  []fakeTxCallW38
	execFn      func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	queryRowFn  func(ctx context.Context, sql string, args ...any) pgx.Row
	queryFn     func(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	commitErr   error
	rollbackErr error
}

func (t *fakeTxW38) Begin(ctx context.Context) (pgx.Tx, error) { return t, nil }
func (t *fakeTxW38) Commit(ctx context.Context) error          { return t.commitErr }
func (t *fakeTxW38) Rollback(ctx context.Context) error        { return t.rollbackErr }
func (t *fakeTxW38) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (t *fakeTxW38) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults { return nil }
func (t *fakeTxW38) LargeObjects() pgx.LargeObjects                               { return pgx.LargeObjects{} }
func (t *fakeTxW38) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (t *fakeTxW38) Conn() *pgx.Conn { return nil }

func (t *fakeTxW38) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	t.mu.Lock()
	t.execCalls = append(t.execCalls, fakeTxCallW38{sql: sql, args: append([]any(nil), args...)})
	fn := t.execFn
	t.mu.Unlock()
	if fn != nil {
		return fn(ctx, sql, args...)
	}
	return pgconn.NewCommandTag("OK 1"), nil
}

func (t *fakeTxW38) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	t.mu.Lock()
	t.queryCalls = append(t.queryCalls, fakeTxCallW38{sql: sql, args: append([]any(nil), args...)})
	fn := t.queryFn
	t.mu.Unlock()
	if fn != nil {
		return fn(ctx, sql, args...)
	}
	return &fakeRowsW38{}, nil
}

func (t *fakeTxW38) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	t.mu.Lock()
	t.queryCalls = append(t.queryCalls, fakeTxCallW38{sql: sql, args: append([]any(nil), args...)})
	fn := t.queryRowFn
	t.mu.Unlock()
	if fn != nil {
		return fn(ctx, sql, args...)
	}
	return fakeRowW38{}
}

func newTestAEADW38(t *testing.T) cipher.AEAD {
	t.Helper()
	key := bytes.Repeat([]byte{0x42}, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	return aead
}

func TestStoreTerraformStateCryptoParseAndGuardsRaceW38(t *testing.T) {
	ctx := context.Background()
	aead := newTestAEADW38(t)
	resID, err := NewID()
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	otherResID, err := NewID()
	if err != nil {
		t.Fatalf("NewID other: %v", err)
	}
	lineage := "11111111-2222-3333-4444-555555555555"

	for i, s := range []*Store{
		nil,
		{},
		{pool: new(pgxpool.Pool)},
		{terraformStateAEAD: aead},
	} {
		if _, err := s.stateAEAD(); !errors.Is(err, ErrUnavailable) {
			t.Errorf("stateAEAD bad[%d] = %v, want ErrUnavailable", i, err)
		}
		if _, err := s.sealTerraformState(resID, []byte("x")); !errors.Is(err, ErrUnavailable) {
			t.Errorf("sealTerraformState bad[%d] = %v, want ErrUnavailable", i, err)
		}
		if _, err := s.openTerraformState(resID, bytes.Repeat([]byte{1}, 64)); !errors.Is(err, ErrUnavailable) {
			t.Errorf("openTerraformState bad[%d] = %v, want ErrUnavailable", i, err)
		}
	}

	st := &Store{pool: new(pgxpool.Pool), terraformStateAEAD: aead}
	if got, err := st.stateAEAD(); err != nil || got == nil {
		t.Fatalf("stateAEAD configured = (%v, %v)", got, err)
	}

	plainBody := []byte(fmt.Sprintf(`{"version":4,"terraform_version":"1.9.8","serial":7,"lineage":%q}`, lineage))
	hdr, digest, err := parseTerraformState(plainBody)
	if err != nil {
		t.Fatalf("parseTerraformState plaintext: %v", err)
	}
	wantSum := sha256.Sum256(plainBody)
	if hdr.Version != 4 || hdr.Serial != 7 || hdr.Lineage != lineage || digest != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("parseTerraformState plaintext mismatch: hdr=%+v digest=%q", hdr, digest)
	}

	encBody := []byte(fmt.Sprintf(`{"version":0,"serial":0,"lineage":%q,"encrypted_data":"YWJj","encryption_version":"v1"}`, lineage))
	encHdr, encDigest, err := parseTerraformState(encBody)
	if err != nil {
		t.Fatalf("parseTerraformState encrypted: %v", err)
	}
	wantEncSum := sha256.Sum256(encBody)
	if encHdr.Version != 0 || encHdr.EncryptionVersion != "v1" || encDigest != hex.EncodeToString(wantEncSum[:]) {
		t.Fatalf("parseTerraformState encrypted mismatch: hdr=%+v digest=%q", encHdr, encDigest)
	}

	for i, bad := range [][]byte{
		nil,
		{},
		[]byte(`{not-json`),
		[]byte(fmt.Sprintf(`{"version":4,"terraform_version":"1.9.0","serial":-1,"lineage":%q}`, lineage)),
		[]byte(`{"version":4,"terraform_version":"1.9.0","serial":1,"lineage":"bad-lineage"}`),
		[]byte(fmt.Sprintf(`{"version":3,"terraform_version":"1.9.0","serial":1,"lineage":%q}`, lineage)),
		[]byte(fmt.Sprintf(`{"version":4,"terraform_version":%q,"serial":1,"lineage":%q}`, strings.Repeat("1", 65), lineage)),
		[]byte(fmt.Sprintf(`{"version":4,"terraform_version":"1.9.0","serial":1,"lineage":%q,"encrypted_data":"abc","encryption_version":"v1"}`, lineage)),
		[]byte(fmt.Sprintf(`{"version":0,"serial":1,"lineage":%q,"encrypted_data":"abc","encryption_version":%q}`, lineage, strings.Repeat("v", 65))),
		[]byte(fmt.Sprintf(`{"version":0,"terraform_version":"1.9.0","serial":1,"lineage":%q,"encrypted_data":"abc","encryption_version":"v1"}`, lineage)),
	} {
		if _, _, err := parseTerraformState(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("parseTerraformState bad[%d] = %v, want ErrInvalid", i, err)
		}
	}

	ct1, err := st.sealTerraformState(resID, plainBody)
	if err != nil {
		t.Fatalf("sealTerraformState ct1: %v", err)
	}
	ct2, err := st.sealTerraformState(resID, plainBody)
	if err != nil {
		t.Fatalf("sealTerraformState ct2: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatalf("sealTerraformState reused nonce across calls")
	}
	opened, err := st.openTerraformState(resID, ct1)
	if err != nil || !bytes.Equal(opened, plainBody) {
		t.Fatalf("openTerraformState roundtrip = (%q, %v)", opened, err)
	}
	if _, err := st.openTerraformState(otherResID, ct1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("openTerraformState wrong AAD = %v, want ErrUnavailable", err)
	}
	if _, err := st.openTerraformState(resID, ct1[:aead.NonceSize()+aead.Overhead()]); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("openTerraformState truncated = %v, want ErrUnavailable", err)
	}
	tampered := append([]byte(nil), ct1...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := st.openTerraformState(resID, tampered); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("openTerraformState tampered = %v, want ErrUnavailable", err)
	}

	validLockRaw := []byte(fmt.Sprintf(`{"ID":%q,"Operation":"OperationTypeApply","Who":"ci@host","Version":"1.9.8","Path":"state"}`, lineage))
	lock, err := lockFromJSON(validLockRaw)
	if err != nil || lock.ID != lineage || lock.Operation != "OperationTypeApply" {
		t.Fatalf("lockFromJSON valid = (%+v, %v)", lock, err)
	}
	for i, badLock := range [][]byte{
		nil,
		bytes.Repeat([]byte("a"), (32<<10)+1),
		[]byte(`{bad`),
		[]byte(`{"ID":"not-uuid","Operation":"apply"}`),
		[]byte(fmt.Sprintf(`{"ID":%q,"Operation":""}`, lineage)),
		[]byte(fmt.Sprintf(`{"ID":%q,"Operation":%q}`, lineage, strings.Repeat("o", 129))),
		[]byte(fmt.Sprintf(`{"ID":%q,"Operation":"apply","Who":%q}`, lineage, strings.Repeat("w", 257))),
		[]byte(fmt.Sprintf(`{"ID":%q,"Operation":"apply","Version":%q}`, lineage, strings.Repeat("v", 65))),
		[]byte(fmt.Sprintf(`{"ID":%q,"Operation":"apply","Path":%q}`, lineage, strings.Repeat("p", 1025))),
	} {
		if _, err := lockFromJSON(badLock); !errors.Is(err, ErrInvalid) {
			t.Errorf("lockFromJSON bad[%d] = %v, want ErrInvalid", i, err)
		}
	}
	if got := lockStateKey(resID); got != "runner-vm-terraform-state:"+resID {
		t.Errorf("lockStateKey = %q", got)
	}
	if got := string(terraformStateAAD(resID)); got != "ra8ci-runner-terraform-state:"+resID {
		t.Errorf("terraformStateAAD = %q", got)
	}

	txOK := &fakeTxW38{}
	if err := lockStateRow(ctx, txOK, resID); err != nil {
		t.Fatalf("lockStateRow ok: %v", err)
	}
	if len(txOK.execCalls) != 1 || !strings.Contains(txOK.execCalls[0].sql, "pg_advisory_xact_lock") {
		t.Fatalf("lockStateRow execCalls = %+v", txOK.execCalls)
	}
	txFail := &fakeTxW38{execFn: func(context.Context, string, ...any) (pgconn.CommandTag, error) {
		return pgconn.CommandTag{}, errors.New("lock lost")
	}}
	if err := lockStateRow(ctx, txFail, resID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("lockStateRow err = %v, want ErrUnavailable", err)
	}

	noAEAD := &Store{pool: new(pgxpool.Pool)}
	if _, _, err := (*Store)(nil).ReadRunnerVMTerraformState(ctx, resID); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil ReadRunnerVMTerraformState = %v", err)
	}
	if _, _, err := noAEAD.ReadRunnerVMTerraformState(ctx, resID); !errors.Is(err, ErrUnavailable) {
		t.Errorf("noAEAD ReadRunnerVMTerraformState = %v", err)
	}
	if _, err := (&Store{}).RunnerVMTerraformStateLocked(ctx, resID); !errors.Is(err, ErrInvalid) {
		t.Errorf("RunnerVMTerraformStateLocked = %v", err)
	}
	if _, _, err := (&Store{}).LockRunnerVMTerraformState(ctx, "actor", resID, validLockRaw); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil-pool LockRunnerVMTerraformState = %v", err)
	}
	if _, _, err := noAEAD.LockRunnerVMTerraformState(ctx, "actor", resID, []byte(`{}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad-json LockRunnerVMTerraformState = %v", err)
	}
	if _, _, err := (&Store{}).UnlockRunnerVMTerraformState(ctx, "actor", resID, validLockRaw); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil-pool UnlockRunnerVMTerraformState = %v", err)
	}
	if _, _, err := noAEAD.UnlockRunnerVMTerraformState(ctx, "actor", resID, []byte(`{}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad-json UnlockRunnerVMTerraformState = %v", err)
	}
	if err := (&Store{}).WriteRunnerVMTerraformState(ctx, "actor", resID, lineage, plainBody); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil-pool WriteRunnerVMTerraformState = %v", err)
	}
	if err := noAEAD.WriteRunnerVMTerraformState(ctx, "actor", resID, lineage, []byte(`{}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad-body WriteRunnerVMTerraformState = %v", err)
	}
	if err := noAEAD.WriteRunnerVMTerraformState(ctx, "actor", resID, lineage, plainBody); !errors.Is(err, ErrUnavailable) {
		t.Errorf("noAEAD WriteRunnerVMTerraformState = %v", err)
	}
	if err := (&Store{}).DeleteRunnerVMTerraformState(ctx, "actor", resID, lineage); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil-pool DeleteRunnerVMTerraformState = %v", err)
	}
	if err := noAEAD.DeleteRunnerVMTerraformState(ctx, "actor", resID, "bad-lock"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad-lock DeleteRunnerVMTerraformState = %v", err)
	}
	if _, err := (&Store{}).LookupRunnerVMRepository(ctx, resID); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil-pool LookupRunnerVMRepository = %v", err)
	}
	if _, err := noAEAD.LookupRunnerVMRepository(ctx, "not-a-uuid"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad-id LookupRunnerVMRepository = %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 32; i++ {
				ct, sealErr := st.sealTerraformState(resID, plainBody)
				if sealErr != nil {
					t.Errorf("race seal[%d,%d]: %v", idx, i, sealErr)
					return
				}
				pt, openErr := st.openTerraformState(resID, ct)
				if openErr != nil || !bytes.Equal(pt, plainBody) {
					t.Errorf("race open[%d,%d]: %v", idx, i, openErr)
					return
				}
				if _, _, parseErr := parseTerraformState(encBody); parseErr != nil {
					t.Errorf("race parse[%d,%d]: %v", idx, i, parseErr)
					return
				}
				if _, lockErr := lockFromJSON(validLockRaw); lockErr != nil {
					t.Errorf("race lock[%d,%d]: %v", idx, i, lockErr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func validRunInputW38(t *testing.T) CreateRunInput {
	t.Helper()
	commit := strings.Repeat("a", 40)
	sha64 := strings.Repeat("b", 64)
	return CreateRunInput{
		Trigger:        "manual",
		ActorID:        "actor-1",
		Repository:     "bsikar/ra8-ci",
		Branch:         "main",
		CommitSHA:      commit,
		SnapshotSHA256: sha64,
		CatalogSHA256:  sha64,
		Tasks: []TaskInput{
			{
				Key:             "build",
				Name:            "build",
				Arguments:       json.RawMessage(`{"target":"ra8"}`),
				Tier:            "required",
				Scope:           "runner",
				HostClass:       "linux-x64",
				DeadlineSeconds: 300,
			},
		},
	}
}

func TestStoreRunsValidationTxHelpersAndStoreGuardsRaceW38(t *testing.T) {
	ctx := context.Background()
	base := validRunInputW38(t)
	sha64 := strings.Repeat("c", 64)
	resID1, _ := NewID()
	resID2, _ := NewID()
	runID, _ := NewID()
	taskID, _ := NewID()
	agentID, _ := NewID()

	diamond := base
	diamond.ParentRunID = runID
	diamond.IdempotencyKey = "idem-1"
	diamond.RequestSHA256 = sha64
	diamond.Tasks = []TaskInput{
		{Key: "a", Name: "a", Tier: "required", Scope: "safe-local-read-only", DeadlineSeconds: 60, ReservationID: resID1},
		{Key: "b", Name: "b", Tier: "optional", Scope: "safe-local-write-working-tree", DeadlineSeconds: 60, DependsOnKeys: []string{"a"}},
		{Key: "c", Name: "c", Tier: "nightly", Scope: "linux-vm", DeadlineSeconds: 60, DependsOnKeys: []string{"a"}},
		{Key: "d", Name: "d", Tier: "required", Scope: "windows-vm", DeadlineSeconds: 60, DependsOnKeys: []string{"b", "c"}, ReservationID: resID2},
		{Key: "e", Name: "e", Tier: "required", Scope: "hil", DeadlineSeconds: 60, DependsOnKeys: []string{"d"}},
	}
	if err := validateRun(diamond); err != nil {
		t.Fatalf("validateRun diamond: %v", err)
	}

	mutate := func(fn func(*CreateRunInput)) CreateRunInput {
		cp := validRunInputW38(t)
		cp.Tasks = append([]TaskInput(nil), cp.Tasks...)
		fn(&cp)
		return cp
	}
	tooManyTasks := make([]TaskInput, 101)
	for i := range tooManyTasks {
		tooManyTasks[i] = TaskInput{Key: fmt.Sprintf("k%d", i), Name: "n", Tier: "required", Scope: "runner", DeadlineSeconds: 10}
	}
	badRuns := []CreateRunInput{
		mutate(func(r *CreateRunInput) { r.Trigger = "" }),
		mutate(func(r *CreateRunInput) { r.ParentRunID = "bad-id" }),
		mutate(func(r *CreateRunInput) { r.IdempotencyKey = "k" }),
		mutate(func(r *CreateRunInput) { r.IdempotencyKey = "k"; r.RequestSHA256 = "short" }),
		mutate(func(r *CreateRunInput) { r.Tasks = nil }),
		mutate(func(r *CreateRunInput) { r.Tasks = tooManyTasks }),
		mutate(func(r *CreateRunInput) { r.Tasks[0].Key = " bad " }),
		mutate(func(r *CreateRunInput) { r.Tasks[0].Tier = "bogus" }),
		mutate(func(r *CreateRunInput) { r.Tasks[0].Scope = "bogus" }),
		mutate(func(r *CreateRunInput) { r.Tasks[0].DeadlineSeconds = 0 }),
		mutate(func(r *CreateRunInput) { r.Tasks[0].DeadlineSeconds = 86401 }),
		mutate(func(r *CreateRunInput) { r.Tasks[0].ReservationID = "not-uuid" }),
		mutate(func(r *CreateRunInput) { r.Tasks[0].Arguments = json.RawMessage(`[1,2]`) }),
		mutate(func(r *CreateRunInput) { r.Tasks = append(r.Tasks, r.Tasks[0]) }),
		mutate(func(r *CreateRunInput) {
			r.Tasks = []TaskInput{
				{Key: "t1", Name: "t1", Tier: "required", Scope: "runner", DeadlineSeconds: 10, ReservationID: resID1},
				{Key: "t2", Name: "t2", Tier: "required", Scope: "runner", DeadlineSeconds: 10, ReservationID: resID1},
			}
		}),
		mutate(func(r *CreateRunInput) { r.Tasks[0].DependsOnKeys = []string{"missing"} }),
		mutate(func(r *CreateRunInput) {
			r.Tasks = []TaskInput{
				{Key: "t1", Name: "t1", Tier: "required", Scope: "runner", DeadlineSeconds: 10},
				{Key: "t2", Name: "t2", Tier: "required", Scope: "runner", DeadlineSeconds: 10, DependsOnKeys: []string{"t1", "t1"}},
			}
		}),
		mutate(func(r *CreateRunInput) { r.Tasks[0].DependsOnKeys = []string{"build"} }),
		mutate(func(r *CreateRunInput) {
			r.Tasks = []TaskInput{
				{Key: "t1", Name: "t1", Tier: "required", Scope: "runner", DeadlineSeconds: 10, DependsOnKeys: []string{"t2"}},
				{Key: "t2", Name: "t2", Tier: "required", Scope: "runner", DeadlineSeconds: 10, DependsOnKeys: []string{"t1"}},
			}
		}),
	}
	for i, br := range badRuns {
		if err := validateRun(br); !errors.Is(err, ErrInvalid) {
			t.Errorf("validateRun bad[%d] = %v, want ErrInvalid", i, err)
		}
	}

	makeResTx := func(repo, commit, state string, cleanup bool, scanErr error) *fakeTxW38 {
		return &fakeTxW38{
			queryRowFn: func(context.Context, string, ...any) pgx.Row {
				return fakeRowW38{scanFn: func(dest ...any) error {
					if scanErr != nil {
						return scanErr
					}
					*(dest[0].(*string)) = repo
					*(dest[1].(*string)) = commit
					*(dest[2].(*string)) = state
					*(dest[3].(*bool)) = cleanup
					return nil
				}}
			},
		}
	}
	if err := verifyTaskReservation(ctx, makeResTx("", "", "", false, pgx.ErrNoRows), resID1, base.Repository, base.CommitSHA); !errors.Is(err, ErrNotFound) {
		t.Errorf("verifyTaskReservation no rows = %v", err)
	}
	if err := verifyTaskReservation(ctx, makeResTx("", "", "", false, errors.New("boom")), resID1, base.Repository, base.CommitSHA); !errors.Is(err, ErrUnavailable) {
		t.Errorf("verifyTaskReservation err = %v", err)
	}
	for i, tx := range []*fakeTxW38{
		makeResTx(base.Repository, base.CommitSHA, "released", false, nil),
		makeResTx(base.Repository, base.CommitSHA, "running", true, nil),
		makeResTx("other/repo", base.CommitSHA, "running", false, nil),
		makeResTx(base.Repository, strings.Repeat("9", 40), "running", false, nil),
	} {
		if err := verifyTaskReservation(ctx, tx, resID1, base.Repository, base.CommitSHA); !errors.Is(err, ErrConflict) {
			t.Errorf("verifyTaskReservation conflict[%d] = %v", i, err)
		}
	}
	if err := verifyTaskReservation(ctx, makeResTx(base.Repository, base.CommitSHA, "running", false, nil), resID1, base.Repository, base.CommitSHA); err != nil {
		t.Errorf("verifyTaskReservation valid = %v", err)
	}

	lockTxNoRows := &fakeTxW38{queryRowFn: func(context.Context, string, ...any) pgx.Row {
		return fakeRowW38{scanFn: func(...any) error { return pgx.ErrNoRows }}
	}}
	if err := withRunLock(ctx, lockTxNoRows, runID); !errors.Is(err, ErrNotFound) {
		t.Errorf("withRunLock no rows = %v", err)
	}
	lockTxErr := &fakeTxW38{queryRowFn: func(context.Context, string, ...any) pgx.Row {
		return fakeRowW38{scanFn: func(...any) error { return errors.New("io") }}
	}}
	if err := withRunLock(ctx, lockTxErr, runID); err == nil {
		t.Errorf("withRunLock err = nil")
	}
	lockTxOK := &fakeTxW38{queryRowFn: func(context.Context, string, ...any) pgx.Row {
		return fakeRowW38{scanFn: func(dest ...any) error {
			*(dest[0].(*string)) = runID
			return nil
		}}
	}}
	if err := withRunLock(ctx, lockTxOK, runID); err != nil {
		t.Errorf("withRunLock ok = %v", err)
	}

	withPool := &Store{pool: new(pgxpool.Pool)}
	if _, err := (&Store{}).CreateRun(ctx, base); !errors.Is(err, ErrUnavailable) {
		t.Errorf("nil-pool CreateRun = %v", err)
	}
	if _, err := withPool.CreateRun(nil, base); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil-ctx CreateRun = %v", err)
	}
	if _, err := withPool.CreateRun(ctx, CreateRunInput{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid CreateRun = %v", err)
	}
	if _, err := (&Store{}).GetRun(ctx, runID); !errors.Is(err, ErrUnavailable) {
		t.Errorf("nil-pool GetRun = %v", err)
	}
	if _, err := withPool.GetRun(nil, runID); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil-ctx GetRun = %v", err)
	}
	if _, err := withPool.GetRun(ctx, "bad"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad-id GetRun = %v", err)
	}
	if _, err := (&Store{}).GetRunEvents(ctx, runID, 0, 10); !errors.Is(err, ErrUnavailable) {
		t.Errorf("nil-pool GetRunEvents = %v", err)
	}
	if _, err := withPool.GetRunEvents(ctx, runID, -1, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("negative-after GetRunEvents = %v", err)
	}
	if _, err := withPool.GetRunEvents(ctx, runID, 0, 1001); !errors.Is(err, ErrInvalid) {
		t.Errorf("huge-limit GetRunEvents = %v", err)
	}

	if _, err := Open(ctx, "   "); !errors.Is(err, ErrInvalid) {
		t.Errorf("Open empty = %v", err)
	}
	if _, err := Open(ctx, "://bad-dsn"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Open bad dsn = %v", err)
	}
	if _, err := OpenWithTerraformStateKey(ctx, "postgres://unused", make([]byte, 16)); !errors.Is(err, ErrInvalid) {
		t.Errorf("OpenWithTerraformStateKey short key = %v", err)
	}
	if _, err := OpenWithTerraformStateKey(ctx, "", make([]byte, 32)); !errors.Is(err, ErrInvalid) {
		t.Errorf("OpenWithTerraformStateKey empty dsn = %v", err)
	}
	(*Store)(nil).Close()
	(&Store{}).Close()

	if nullable("") != nil || nullable("abc") != "abc" {
		t.Errorf("nullable unexpected result")
	}
	if out, ok := validObject(nil); !ok || string(out) != "{}" {
		t.Errorf("validObject(nil) = (%q, %v)", out, ok)
	}
	if _, ok := validObject(json.RawMessage(`{bad`)); ok {
		t.Errorf("validObject bad json unexpectedly ok")
	}
	if _, ok := validObject(json.RawMessage(`[]`)); ok {
		t.Errorf("validObject array unexpectedly ok")
	}
	if _, ok := validObject(json.RawMessage(`null`)); ok {
		t.Errorf("validObject null unexpectedly ok")
	}

	goodHost := StartAttemptInput{
		TaskID:       taskID,
		AgentID:      agentID,
		ActorID:      "agent-1",
		Engine:       "ra8ci-worker",
		HostCores:    4,
		HostRAMBytes: 8 << 30,
		HostLoad:     0.75,
		HostFacts:    json.RawMessage(`{"os":"linux"}`),
	}
	if !validHostFacts(goodHost) {
		t.Fatalf("validHostFacts(good) = false")
	}
	for i, badHost := range []StartAttemptInput{
		func() StartAttemptInput { c := goodHost; c.TaskID = "bad"; return c }(),
		func() StartAttemptInput { c := goodHost; c.AgentID = "bad"; return c }(),
		func() StartAttemptInput { c := goodHost; c.ActorID = ""; return c }(),
		func() StartAttemptInput { c := goodHost; c.Engine = ""; return c }(),
		func() StartAttemptInput { c := goodHost; c.Engine = strings.Repeat("e", 65); return c }(),
		func() StartAttemptInput { c := goodHost; c.HostCores = 0; return c }(),
		func() StartAttemptInput { c := goodHost; c.HostRAMBytes = 0; return c }(),
		func() StartAttemptInput { c := goodHost; c.HostLoad = -0.1; return c }(),
		func() StartAttemptInput { c := goodHost; c.HostLoad = math.NaN(); return c }(),
		func() StartAttemptInput { c := goodHost; c.HostLoad = math.Inf(1); return c }(),
		func() StartAttemptInput { c := goodHost; c.HostFacts = json.RawMessage(`"str"`); return c }(),
	} {
		if validHostFacts(badHost) {
			t.Errorf("validHostFacts bad[%d] = true, want false", i)
		}
	}

	txAudit := &fakeTxW38{}
	if err := appendAudit(ctx, txAudit, "actor", "action", "run", runID, "ok", "queued", "running", runID, nil); err != nil {
		t.Fatalf("appendAudit nil reason: %v", err)
	}
	if err := appendAudit(ctx, txAudit, "actor", "action", "run", runID, "ok", "", "", "", map[string]any{"k": "v"}); err != nil {
		t.Fatalf("appendAudit map reason: %v", err)
	}
	if err := appendAudit(ctx, txAudit, "actor", "action", "run", runID, "ok", "", "", "", make(chan int)); err == nil {
		t.Fatalf("appendAudit bad json = nil")
	}
	if err := appendEvent(ctx, txAudit, runID, "run.created", map[string]any{"n": 1}); err != nil {
		t.Fatalf("appendEvent ok: %v", err)
	}
	if err := appendEvent(ctx, txAudit, runID, "run.created", make(chan int)); err == nil {
		t.Fatalf("appendEvent bad json = nil")
	}

	if err := (&Store{}).CheckSchema(ctx); !errors.Is(err, ErrUnavailable) {
		t.Errorf("CheckSchema = %v", err)
	}
	if err := (&Store{}).Health(ctx); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Health = %v", err)
	}
	if err := (&Store{}).withTx(ctx, "s", func(pgx.Tx) error { return nil }); !errors.Is(err, ErrUnavailable) {
		t.Errorf("withTx nil pool = %v", err)
	}
	if err := withPool.withTx(nil, "s", func(pgx.Tx) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Errorf("withTx nil ctx = %v", err)
	}
	if _, err := (&Store{}).AuthorizeCertificate(ctx, []byte("der"), "r", PermissionRead); !errors.Is(err, ErrUnavailable) {
		t.Errorf("AuthorizeCertificate nil pool = %v", err)
	}
	if _, err := withPool.AuthorizeCertificate(ctx, nil, "r", PermissionRead); !errors.Is(err, ErrInvalid) {
		t.Errorf("AuthorizeCertificate empty der = %v", err)
	}
	if _, err := withPool.AuthorizeCertificate(ctx, []byte("der"), "r", "unknown-perm"); !errors.Is(err, ErrInvalid) {
		t.Errorf("AuthorizeCertificate bad perm = %v", err)
	}
	if _, err := (&Store{}).LookupRunRepository(ctx, runID); !errors.Is(err, ErrUnavailable) {
		t.Errorf("LookupRunRepository nil pool = %v", err)
	}
	if _, err := withPool.LookupRunRepository(ctx, "bad"); !errors.Is(err, ErrInvalid) {
		t.Errorf("LookupRunRepository bad id = %v", err)
	}
	if err := (&Store{}).AuditDenied(ctx, "", "a", "t"); !errors.Is(err, ErrInvalid) {
		t.Errorf("AuditDenied empty actor = %v", err)
	}
	if err := (&Store{}).AuditDenied(ctx, "actor", "a", "t"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("AuditDenied nil pool = %v", err)
	}
	if err := (&Store{}).WaitForReady(ctx, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("WaitForReady zero interval = %v", err)
	}
	shortCtx, cancel := context.WithTimeout(ctx, 12*time.Millisecond)
	defer cancel()
	if err := (&Store{}).WaitForReady(shortCtx, 2*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("WaitForReady timeout = %v, want DeadlineExceeded", err)
	}

	capStore := &Store{}
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tx := &fakeTxW38{}
			for i := 0; i < 40; i++ {
				if err := validateRun(diamond); err != nil {
					t.Errorf("race validateRun: %v", err)
					return
				}
				if !validHostFacts(goodHost) {
					t.Errorf("race validHostFacts false")
					return
				}
				if err := appendAudit(ctx, tx, "actor", "ev", "run", runID, "ok", "", "", runID, map[string]any{"i": i}); err != nil {
					t.Errorf("race appendAudit: %v", err)
					return
				}
				if err := capStore.SetMaxActiveRunnerVMs((idx*40 + i) % 500); err != nil {
					t.Errorf("race SetMaxActiveRunnerVMs: %v", err)
					return
				}
				_ = capStore.maxActiveRunnerVMsLimit()
			}
		}(g)
	}
	wg.Wait()
}

func FuzzStoreTerraformStateAndLockW38(f *testing.F) {
	lineage := "11111111-2222-3333-4444-555555555555"
	f.Add([]byte(fmt.Sprintf(`{"version":4,"terraform_version":"1.9.8","serial":1,"lineage":%q}`, lineage)), []byte(fmt.Sprintf(`{"ID":%q,"Operation":"apply"}`, lineage)), "res-1")
	f.Add([]byte(fmt.Sprintf(`{"version":0,"serial":0,"lineage":%q,"encrypted_data":"YWJj","encryption_version":"v1"}`, lineage)), []byte(`{}`), "")
	f.Add([]byte(`{not-json`), []byte(`{"ID":"bad","Operation":""}`), "res-2")

	key := bytes.Repeat([]byte{0x5a}, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		f.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		f.Fatalf("cipher.NewGCM: %v", err)
	}
	st := &Store{pool: new(pgxpool.Pool), terraformStateAEAD: aead}

	f.Fuzz(func(t *testing.T, stateBody, lockBody []byte, resID string) {
		if len(stateBody) > 64<<10 || len(lockBody) > 64<<10 || len(resID) > 128 {
			return
		}
		if hdr, digest, err := parseTerraformState(stateBody); err == nil {
			if len(digest) != 64 || hdr.Serial < 0 {
				t.Fatalf("invalid parsed header: %+v digest=%q", hdr, digest)
			}
			ct, sealErr := st.sealTerraformState(resID, stateBody)
			if sealErr != nil {
				t.Fatalf("sealTerraformState: %v", sealErr)
			}
			pt, openErr := st.openTerraformState(resID, ct)
			if openErr != nil || !bytes.Equal(pt, stateBody) {
				t.Fatalf("openTerraformState mismatch: err=%v", openErr)
			}
		}
		_, _ = st.openTerraformState(resID, stateBody)
		if lock, err := lockFromJSON(lockBody); err == nil {
			if lock.Operation == "" || len(lock.Operation) > 128 {
				t.Fatalf("invalid lock accepted: %+v", lock)
			}
		}
	})
}

func FuzzStoreValidateRunAndHostFactsW38(f *testing.F) {
	f.Add("manual", "actor", "bsikar/ra8-ci", "main", "required", "runner", 60, `{"k":"v"}`, 0.5)
	f.Add("", "actor", "bsikar/ra8-ci", "main", "bogus", "bad", 0, `[]`, -1.0)
	f.Add("push", "a", "o/r", "", "nightly", "hil", 86400, ``, 2.25)

	commit := strings.Repeat("a", 40)
	sha64 := strings.Repeat("b", 64)
	validTaskID, err := NewID()
	if err != nil {
		f.Fatalf("NewID: %v", err)
	}

	f.Fuzz(func(t *testing.T, trigger, actor, repo, branch, tier, scope string, deadline int, rawArgs string, load float64) {
		if len(rawArgs) > 4096 {
			return
		}
		in := CreateRunInput{
			Trigger:        trigger,
			ActorID:        actor,
			Repository:     repo,
			Branch:         branch,
			CommitSHA:      commit,
			SnapshotSHA256: sha64,
			CatalogSHA256:  sha64,
			Tasks: []TaskInput{
				{
					Key:             "task-1",
					Name:            "task-1",
					Arguments:       json.RawMessage(rawArgs),
					Tier:            tier,
					Scope:           scope,
					DeadlineSeconds: deadline,
				},
			},
		}
		err := validateRun(in)
		if err == nil {
			if !validScope(scope) || deadline < 1 || deadline > 86400 {
				t.Fatalf("validateRun accepted invalid scope/deadline: %q %d", scope, deadline)
			}
		}
		_, _ = validObject(json.RawMessage(rawArgs))
		_ = validHostFacts(StartAttemptInput{
			TaskID:       validTaskID,
			ActorID:      actor,
			Engine:       trigger,
			HostCores:    1,
			HostRAMBytes: 1024,
			HostLoad:     load,
			HostFacts:    json.RawMessage(rawArgs),
		})
	})
}
