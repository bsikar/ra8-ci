package store

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const maxTerraformStateBytes = 16 << 20

var terraformLineagePattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

type terraformStateLock struct {
	ID        string `json:"ID"`
	Operation string `json:"Operation"`
	Info      string `json:"Info"`
	Who       string `json:"Who"`
	Version   string `json:"Version"`
	Created   string `json:"Created"`
	Path      string `json:"Path"`
}

type terraformStateHeader struct {
	Version           int    `json:"version"`
	TerraformVersion  string `json:"terraform_version"`
	Serial            int64  `json:"serial"`
	Lineage           string `json:"lineage"`
	EncryptedData     string `json:"encrypted_data"`
	EncryptionVersion string `json:"encryption_version"`
}

func (s *Store) stateAEAD() (cipher.AEAD, error) {
	if s == nil || s.pool == nil || s.terraformStateAEAD == nil {
		return nil, fmt.Errorf("%w: Terraform state encryption is not configured", ErrUnavailable)
	}
	return s.terraformStateAEAD, nil
}

func terraformStateAAD(reservationID string) []byte {
	return []byte("ra8ci-runner-terraform-state:" + reservationID)
}

func parseTerraformState(body []byte) (terraformStateHeader, string, error) {
	if len(body) == 0 || len(body) > maxTerraformStateBytes {
		return terraformStateHeader{}, "", ErrInvalid
	}
	var header terraformStateHeader
	if err := json.Unmarshal(body, &header); err != nil || header.Serial < 0 ||
		!terraformLineagePattern.MatchString(header.Lineage) {
		return terraformStateHeader{}, "", fmt.Errorf("%w: invalid Terraform state envelope", ErrInvalid)
	}
	plaintext := header.Version == 4 && len(header.TerraformVersion) > 0 &&
		len(header.TerraformVersion) <= 64 && header.EncryptedData == "" && header.EncryptionVersion == ""
	encrypted := header.Version == 0 && header.TerraformVersion == "" &&
		len(header.EncryptedData) > 0 && len(header.EncryptionVersion) > 0 && len(header.EncryptionVersion) <= 64
	if !plaintext && !encrypted {
		return terraformStateHeader{}, "", fmt.Errorf("%w: invalid Terraform state envelope", ErrInvalid)
	}
	sum := sha256.Sum256(body)
	return header, hex.EncodeToString(sum[:]), nil
}

func (s *Store) sealTerraformState(reservationID string, body []byte) ([]byte, error) {
	aead, err := s.stateAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("%w: generate Terraform state nonce: %v", ErrUnavailable, err)
	}
	return append(nonce, aead.Seal(nil, nonce, body, terraformStateAAD(reservationID))...), nil
}

func (s *Store) openTerraformState(reservationID string, ciphertext []byte) ([]byte, error) {
	aead, err := s.stateAEAD()
	if err != nil {
		return nil, err
	}
	if len(ciphertext) <= aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("%w: encrypted Terraform state is truncated", ErrUnavailable)
	}
	nonce := ciphertext[:aead.NonceSize()]
	body, err := aead.Open(nil, nonce, ciphertext[aead.NonceSize():], terraformStateAAD(reservationID))
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt Terraform state: %v", ErrUnavailable, err)
	}
	return body, nil
}

func lockFromJSON(raw []byte) (terraformStateLock, error) {
	if len(raw) == 0 || len(raw) > 32<<10 {
		return terraformStateLock{}, ErrInvalid
	}
	var lock terraformStateLock
	if err := json.Unmarshal(raw, &lock); err != nil || !terraformLineagePattern.MatchString(lock.ID) || lock.Operation == "" || len(lock.Operation) > 128 || len(lock.Who) > 256 || len(lock.Version) > 64 || len(lock.Path) > 1024 {
		return terraformStateLock{}, fmt.Errorf("%w: invalid Terraform lock info", ErrInvalid)
	}
	return lock, nil
}

func lockStateKey(reservationID string) string { return "runner-vm-terraform-state:" + reservationID }

func lockStateRow(ctx context.Context, tx pgx.Tx, reservationID string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 31))", lockStateKey(reservationID)); err != nil {
		return fmt.Errorf("%w: lock Terraform state row: %v", ErrUnavailable, err)
	}
	return nil
}

// ReadRunnerVMTerraformState returns the decrypted state only to its separately
// authorized HTTP caller. State is encrypted at rest in PostgreSQL.
func (s *Store) ReadRunnerVMTerraformState(ctx context.Context, reservationID string) ([]byte, bool, error) {
	if s == nil || s.pool == nil || !ValidID(reservationID) {
		return nil, false, ErrInvalid
	}
	if _, err := s.stateAEAD(); err != nil {
		return nil, false, err
	}
	var ciphertext []byte
	var wantHash sql.NullString
	err := s.pool.QueryRow(ctx, `SELECT state_ciphertext,state_sha256 FROM runner_vm_terraform_states WHERE runner_vm_id=$1`, reservationID).
		Scan(&ciphertext, &wantHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: read Terraform state: %v", ErrUnavailable, err)
	}
	if len(ciphertext) == 0 {
		return nil, false, nil
	}
	body, err := s.openTerraformState(reservationID, ciphertext)
	if err != nil {
		return nil, false, err
	}
	got := sha256.Sum256(body)
	if !wantHash.Valid || hex.EncodeToString(got[:]) != wantHash.String {
		return nil, false, fmt.Errorf("%w: Terraform state digest mismatch", ErrUnavailable)
	}
	return body, true, nil
}

// DefaultTerraformStateLockTTL is the duration after which an abandoned
// Terraform state lock (for example after OOM/SIGKILL of tofu) is considered
// stale and eligible for automatic expiration. It exceeds the 20m operation
// timeout so active applies are never preempted.
const DefaultTerraformStateLockTTL = 30 * time.Minute

// SetTerraformStateLockTTL overrides the stale-lock expiration TTL. Zero resets
// to DefaultTerraformStateLockTTL.
func (s *Store) SetTerraformStateLockTTL(ttl time.Duration) error {
	if s == nil || ttl < 0 {
		return ErrInvalid
	}
	if ttl == 0 {
		s.terraformLockTTLSecond.Store(0)
		return nil
	}
	secs := int64(ttl / time.Second)
	if secs < 1 {
		secs = 1
	}
	s.terraformLockTTLSecond.Store(secs)
	return nil
}

func (s *Store) terraformStateLockTTL() time.Duration {
	if s != nil {
		if secs := s.terraformLockTTLSecond.Load(); secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return DefaultTerraformStateLockTTL
}

func (s *Store) isTerraformLockStale(lockedAt sql.NullTime, now time.Time) bool {
	if !lockedAt.Valid || now.IsZero() {
		return false
	}
	return now.Sub(lockedAt.Time) >= s.terraformStateLockTTL()
}

// RunnerVMTerraformStateLocked reports whether an active Terraform client owns
// the reservation state lock. Stale locks older than the lock TTL are expired
// atomically so an OOM/SIGKILLed process cannot permanently wedge reconciliation.
func (s *Store) RunnerVMTerraformStateLocked(ctx context.Context, reservationID string) (bool, error) {
	if s == nil || s.pool == nil || !ValidID(reservationID) {
		return false, ErrInvalid
	}
	var lockID *string
	var lockedAt sql.NullTime
	var now time.Time
	err := s.pool.QueryRow(ctx, `SELECT lock_id::text,locked_at,clock_timestamp() FROM runner_vm_terraform_states WHERE runner_vm_id=$1`, reservationID).Scan(&lockID, &lockedAt, &now)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && lockID == nil) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: inspect Terraform state lock: %v", ErrUnavailable, err)
	}
	if !s.isTerraformLockStale(lockedAt, now) {
		return true, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: begin stale Terraform state lock expiry: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var curID *string
	var curLockedAt sql.NullTime
	var curNow time.Time
	err = tx.QueryRow(ctx, `SELECT lock_id::text,locked_at,clock_timestamp() FROM runner_vm_terraform_states WHERE runner_vm_id=$1 FOR UPDATE`, reservationID).Scan(&curID, &curLockedAt, &curNow)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && curID == nil) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: lock stale Terraform state for expiry: %v", ErrUnavailable, err)
	}
	if !s.isTerraformLockStale(curLockedAt, curNow) {
		return true, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE runner_vm_terraform_states SET lock_id=NULL,lock_info=NULL,locked_at=NULL,updated_at=clock_timestamp() WHERE runner_vm_id=$1`, reservationID); err != nil {
		return false, fmt.Errorf("%w: expire stale Terraform state lock: %v", ErrUnavailable, err)
	}
	if err := appendAudit(ctx, tx, "system:terraform-lock-ttl", "runner_vm.terraform_state.stale_lock_expired", "runner_vm", reservationID, "ok", "locked", "unlocked", "", map[string]any{
		"expired_lock_id": *curID,
		"locked_at":       curLockedAt.Time.UTC().Format(time.RFC3339),
		"ttl_seconds":     int64(s.terraformStateLockTTL() / time.Second),
	}); err != nil {
		return false, fmt.Errorf("%w: audit stale Terraform state lock expiry: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("%w: commit stale Terraform state lock expiry: %v", ErrUnavailable, err)
	}
	return false, nil
}

// ForceUnlockRunnerVMTerraformState clears any held Terraform state lock for
// operator recovery and records an audit trail entry.
func (s *Store) ForceUnlockRunnerVMTerraformState(ctx context.Context, actor, reservationID, reason string) (bool, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) || strings.TrimSpace(reason) == "" {
		return false, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: begin force unlock Terraform state: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockStateRow(ctx, tx, reservationID); err != nil {
		return false, err
	}
	var currentID *string
	err = tx.QueryRow(ctx, `SELECT lock_id::text FROM runner_vm_terraform_states WHERE runner_vm_id=$1 FOR UPDATE`, reservationID).Scan(&currentID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && currentID == nil) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: read Terraform state lock for force unlock: %v", ErrUnavailable, err)
	}
	if _, err := tx.Exec(ctx, `UPDATE runner_vm_terraform_states SET lock_id=NULL,lock_info=NULL,locked_at=NULL,updated_at=clock_timestamp() WHERE runner_vm_id=$1`, reservationID); err != nil {
		return false, fmt.Errorf("%w: force unlock Terraform state: %v", ErrUnavailable, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.terraform_state.force_unlocked", "runner_vm", reservationID, "ok", "locked", "unlocked", strings.TrimSpace(reason), map[string]any{"lock_id": *currentID}); err != nil {
		return false, fmt.Errorf("%w: audit force unlock Terraform state: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("%w: commit force unlock Terraform state: %v", ErrUnavailable, err)
	}
	return true, nil
}

// LockRunnerVMTerraformState is idempotent for the same Terraform lock ID.
// A different holder receives the durable lock record for a 423 response.
func (s *Store) LockRunnerVMTerraformState(ctx context.Context, actor, reservationID string, raw []byte) ([]byte, bool, error) {
	if s == nil || s.pool == nil || actor == "" || !ValidID(reservationID) {
		return nil, false, ErrInvalid
	}
	lock, err := lockFromJSON(raw)
	if err != nil {
		return nil, false, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: begin Terraform state lock: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockStateRow(ctx, tx, reservationID); err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO runner_vm_terraform_states (runner_vm_id) VALUES ($1) ON CONFLICT DO NOTHING`, reservationID); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, false, fmt.Errorf("%w: runner reservation %s", ErrNotFound, reservationID)
		}
		return nil, false, classifyMutationError(err, "initialize Terraform state lock")
	}
	var currentID *string
	var currentInfo []byte
	var currentLockedAt sql.NullTime
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT lock_id::text,lock_info,locked_at,clock_timestamp() FROM runner_vm_terraform_states WHERE runner_vm_id=$1 FOR UPDATE`, reservationID).Scan(&currentID, &currentInfo, &currentLockedAt, &now); err != nil {
		return nil, false, fmt.Errorf("%w: read Terraform state lock: %v", ErrUnavailable, err)
	}
	if currentID != nil {
		if *currentID == lock.ID {
			return currentInfo, true, nil
		}
		if !s.isTerraformLockStale(currentLockedAt, now) {
			return currentInfo, false, nil
		}
		if err := appendAudit(ctx, tx, actor, "runner_vm.terraform_state.stale_lock_expired", "runner_vm", reservationID, "ok", "locked", "unlocked", "", map[string]any{
			"expired_lock_id": *currentID,
			"locked_at":       currentLockedAt.Time.UTC().Format(time.RFC3339),
			"ttl_seconds":     int64(s.terraformStateLockTTL() / time.Second),
		}); err != nil {
			return nil, false, fmt.Errorf("%w: audit stale Terraform state lock expiry: %v", ErrUnavailable, err)
		}
	}
	_, err = tx.Exec(ctx, `UPDATE runner_vm_terraform_states SET lock_id=$2,lock_info=$3,locked_at=clock_timestamp(),updated_at=clock_timestamp() WHERE runner_vm_id=$1`, reservationID, lock.ID, raw)
	if err != nil {
		return nil, false, fmt.Errorf("%w: persist Terraform state lock: %v", ErrUnavailable, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.terraform_state.locked", "runner_vm", reservationID, "ok", "unlocked", "locked", "", map[string]any{"lock_id": lock.ID, "operation": lock.Operation}); err != nil {
		return nil, false, fmt.Errorf("%w: audit Terraform state lock: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, fmt.Errorf("%w: commit Terraform state lock: %v", ErrUnavailable, err)
	}
	return raw, true, nil
}

// UnlockRunnerVMTerraformState releases only the matching Terraform lock ID.
// A repeated unlock is idempotent; a mismatched lock returns the current info.
func (s *Store) UnlockRunnerVMTerraformState(ctx context.Context, actor, reservationID string, raw []byte) ([]byte, bool, error) {
	if s == nil || s.pool == nil || actor == "" || !ValidID(reservationID) {
		return nil, false, ErrInvalid
	}
	requested, err := lockFromJSON(raw)
	if err != nil {
		return nil, false, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: begin Terraform state unlock: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockStateRow(ctx, tx, reservationID); err != nil {
		return nil, false, err
	}
	var currentID *string
	var currentInfo []byte
	err = tx.QueryRow(ctx, `SELECT lock_id::text,lock_info FROM runner_vm_terraform_states WHERE runner_vm_id=$1 FOR UPDATE`, reservationID).Scan(&currentID, &currentInfo)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && currentID == nil) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: read Terraform state lock for release: %v", ErrUnavailable, err)
	}
	if *currentID != requested.ID {
		return currentInfo, false, nil
	}
	_, err = tx.Exec(ctx, `UPDATE runner_vm_terraform_states SET lock_id=NULL,lock_info=NULL,locked_at=NULL,updated_at=clock_timestamp() WHERE runner_vm_id=$1`, reservationID)
	if err != nil {
		return nil, false, fmt.Errorf("%w: release Terraform state lock: %v", ErrUnavailable, err)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.terraform_state.unlocked", "runner_vm", reservationID, "ok", "locked", "unlocked", "", map[string]any{"lock_id": requested.ID}); err != nil {
		return nil, false, fmt.Errorf("%w: audit Terraform state unlock: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, fmt.Errorf("%w: commit Terraform state unlock: %v", ErrUnavailable, err)
	}
	return nil, true, nil
}

func (s *Store) updateRunnerVMTerraformState(ctx context.Context, actor, reservationID, lockID string, body []byte, remove bool) error {
	if s == nil || s.pool == nil || actor == "" || !ValidID(reservationID) || !terraformLineagePattern.MatchString(lockID) {
		return ErrInvalid
	}
	var header terraformStateHeader
	var digest string
	var ciphertext []byte
	var err error
	if !remove {
		header, digest, err = parseTerraformState(body)
		if err != nil {
			return err
		}
		ciphertext, err = s.sealTerraformState(reservationID, body)
		if err != nil {
			return err
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin Terraform state update: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockStateRow(ctx, tx, reservationID); err != nil {
		return err
	}
	var currentID *string
	var oldLineage *string
	var oldSerial *int64
	var oldHash *string
	err = tx.QueryRow(ctx, `SELECT lock_id::text,lineage,serial,state_sha256 FROM runner_vm_terraform_states WHERE runner_vm_id=$1 FOR UPDATE`, reservationID).
		Scan(&currentID, &oldLineage, &oldSerial, &oldHash)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && currentID == nil {
		return fmt.Errorf("%w: Terraform state update requires an active lock", ErrConflict)
	}
	if err != nil {
		return fmt.Errorf("%w: read Terraform state update fence: %v", ErrUnavailable, err)
	}
	if *currentID != lockID {
		return fmt.Errorf("%w: Terraform state lock ID mismatch", ErrConflict)
	}
	action := "runner_vm.terraform_state.written"
	previous := ""
	next := "present"
	data := map[string]any{"lock_id": lockID}
	if remove {
		if oldHash == nil {
			return tx.Commit(ctx)
		}
		previous = "present"
		action, next = "runner_vm.terraform_state.deleted", "absent"
		data["sha256"] = *oldHash
		_, err = tx.Exec(ctx, `UPDATE runner_vm_terraform_states SET state_ciphertext=NULL,state_sha256=NULL,lineage=NULL,serial=NULL,updated_at=clock_timestamp() WHERE runner_vm_id=$1`, reservationID)
	} else {
		if oldLineage != nil && *oldLineage != header.Lineage {
			return fmt.Errorf("%w: Terraform state lineage changed", ErrConflict)
		}
		if oldSerial != nil {
			if header.Serial < *oldSerial || header.Serial == *oldSerial && *oldHash != digest {
				return fmt.Errorf("%w: Terraform state serial did not advance monotonically", ErrConflict)
			}
			if header.Serial == *oldSerial && *oldHash == digest {
				return tx.Commit(ctx)
			}
		}
		data["serial"], data["lineage"], data["sha256"] = header.Serial, header.Lineage, digest
		_, err = tx.Exec(ctx, `UPDATE runner_vm_terraform_states SET state_ciphertext=$2,state_sha256=$3,lineage=$4,serial=$5,updated_at=clock_timestamp() WHERE runner_vm_id=$1`, reservationID, ciphertext, digest, header.Lineage, header.Serial)
	}
	if err != nil {
		return fmt.Errorf("%w: persist Terraform state: %v", ErrUnavailable, err)
	}
	if err := appendAudit(ctx, tx, actor, action, "runner_vm", reservationID, "ok", previous, next, "", data); err != nil {
		return fmt.Errorf("%w: audit Terraform state update: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit Terraform state update: %v", ErrUnavailable, err)
	}
	return nil
}

// WriteRunnerVMTerraformState accepts only a fresh monotonic state snapshot
// from the current backend-lock holder.
func (s *Store) WriteRunnerVMTerraformState(ctx context.Context, actor, reservationID, lockID string, body []byte) error {
	return s.updateRunnerVMTerraformState(ctx, actor, reservationID, lockID, body, false)
}

// DeleteRunnerVMTerraformState purges a state snapshot only under its lock.
func (s *Store) DeleteRunnerVMTerraformState(ctx context.Context, actor, reservationID, lockID string) error {
	return s.updateRunnerVMTerraformState(ctx, actor, reservationID, lockID, nil, true)
}

// LookupRunnerVMRepository binds backend authorization to the reserved job's
// repository rather than to a caller-supplied path or body field.
func (s *Store) LookupRunnerVMRepository(ctx context.Context, reservationID string) (string, error) {
	if s == nil || s.pool == nil || !ValidID(reservationID) {
		return "", ErrInvalid
	}
	var repository string
	err := s.pool.QueryRow(ctx, `SELECT repository FROM runner_vms WHERE id=$1`, reservationID).Scan(&repository)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("%w: read runner VM repository: %v", ErrUnavailable, err)
	}
	return repository, nil
}
