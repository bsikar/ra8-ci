# Database History Retention and Pruning

`ra8ci db prune` implements bounded, idempotent retention pruning for transient history tables in PostgreSQL.

## Retention Policy

| Table | Retention Rule | Default Age | Rationale |
|---|---|---|---|
| `log_chunks` | Terminal run ended before cutoff | 90 days | Run execution log evidence is retained for 90 days after terminal completion. |
| `agent_artifact_chunks` | Terminal run ended before cutoff | 90 days | Step artifact chunks for completed runs are kept for 90 days alongside logs. |
| `resource_samples` | Terminal run ended before cutoff | 90 days | CPU/memory telemetry samples are retained for 90 days for performance analysis. |
| `github_scaleset_inbox` | `processed_at < cutoff` | 90 days | Webhook payloads are kept for 90 days after processing to aid troubleshooting. |
| `demand_deliveries` | `received_at < cutoff` | 90 days | Delivery deduplication records are retained for 90 days. |
| `idempotency_keys` | `expires_at < now` | Expiry | Keys expire according to their requested TTL. |
| `board_yield_samples` | `recorded_at < cutoff` | 60 days | Twice the 30-day `board.MaxHandoffSampleAge` window used by the dynamic yield estimator. |
| `hil_observations` | `observed_at < cutoff` | 180 days | Retains the HIL hardware timing history that the observation budget reads. |

## Kept Tables (Append-Only Evidence)

All core control-plane entities and audit trails are preserved indefinitely and never pruned:
- `runs`, `tasks`, `task_attempts`, `task_steps`: Primary workflow state and lifecycle history.
- `run_events`, `board_events`: Immutability guarantees for workflow and board timelines.
- `audit`: Append-only governance record of all operations (including prune runs).
- `agent_artifacts`: Artifact metadata manifests remain intact even after data chunks age out.
- `boards`, `board_leases`, `runner_vm*`: Hardware and VM tracking infrastructure.
- `demand_events`, `local_runs`, `local_run_steps`: Demand state and uploaded offline run records.

## Privilege and Role Requirements

The runtime application role (`ra8ci_service`) has no `DELETE` privilege across schema tables. Pruning must be executed using the migration connection string via the `RA8CI_MIGRATION_DATABASE_URL` environment variable.

## Usage

Preview rows eligible for deletion without deleting or writing audit records:

```bash
ra8ci db prune --dry-run
```

Execute pruning in bounded batches:

```bash
ra8ci db prune
```

Output is printed as tab-separated values per table followed by a total count (preceded by `dry run: nothing deleted` when `--dry-run` is set):

```text
log_chunks	0
agent_artifact_chunks	0
resource_samples	0
github_scaleset_inbox	0
demand_deliveries	0
idempotency_keys	0
board_yield_samples	0
hil_observations	0
total	0
```

## Idempotence and Fault Tolerance

- **Idempotent**: Running `ra8ci db prune` consecutively deletes zero rows on subsequent passes if no new rows have expired.
- **Bounded Batches**: Deletions execute in bounded `ctid` batches (default 5,000 rows per statement) inside a single database transaction.
- **Atomic and Interruptible**: `Prune` runs all table batches and writes the `db.prune` audit row within one transaction. Any SQL error, context cancellation, or interruption (`SIGINT`/`SIGTERM`) rolls back the transaction cleanly so no partial deletions are committed without an audit record.
- **Scoped Append-Only Enforcement**: The `hil_observations_append_only` trigger remains enabled globally at all times. During pruning of `hil_observations`, `Prune` sets transaction-local (`is_local = true`) cutoff settings so the trigger permits only `DELETE` statements for rows older than the prune cutoff inside that transaction, then clears them immediately after the `hil_observations` batches complete.
- **Audited**: Whenever at least one row is deleted, a single audit record (`action = "db.prune"`) commits atomically with the deletions and records per-table deletion counts and exact cutoffs.
