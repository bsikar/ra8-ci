# Queue Restart and Crash-Recovery Contract

`ra8ci` persists work across four independent queues and state ledgers. Each queue commits its durable record before acknowledging upstream delivery or mutating downstream hardware/hypervisor state, so a crash between write and acknowledgement recovers deterministically on restart without dropping work or issuing unaudited duplicate side effects.

Note: Queues 2 and 3 are wired into the `ra8ci sync` and `ra8ci board-agent` CLI entrypoints; Queues 1 and 4 are implemented and integration-tested in internal packages awaiting production daemon entrypoint wiring (`RA8CI-16`).

## Summary

| Queue | Durable Point | Resume Path | Post-Crash Guarantee |
|---|---|---|---|
| GitHub scale-set & webhook inbox | PostgreSQL `github_scaleset_inbox` (`Store.SaveGitHubMessage`) and `demand_events` (`Store.RecordDemandEvent`) transaction commit | `github.ControllerSession.Run` / `github.Controller.Run` startup `StoreInbox.Pending` drain; `demand.Reconciler.Pass` | At-least-once replay before new polling; idempotent deduplication and session-fenced acknowledgement |
| Local offline run spool | Temp write + `fsync` + hard-link (`Spool.BeginWithMetadata`, `Spool.Finish`) in owner-only outbox; PostgreSQL `Store.IngestLocalRun` commit | `ra8ci sync` (`syncclient.SyncPending`) | Append-only local records; at-least-once upload deduplicated by `(principal_id, local_id)` and canonical `payload_sha256` |
| Board-agent generation state | Temp write + `fsync` + atomic rename + directory sync (`FileHighWater.Advance`) before `AcknowledgeGrant` | `ra8ci board-agent` (`boardagent.Agent.Run` immediate `Agent.Reconcile`) | Monotonic generation fencing; idempotent grant completion on match, fail-closed `Quarantined` transition on rollback |
| Runner-VM lifecycle ledger | PostgreSQL `Store.ReserveRunnerVM` and `Store.BeginRunnerVMOperation` (`unknown_outcome = true`) commit before guest mutation | `github.Controller.Run` startup and 15s idle `scaler.Handler.Reconcile`, plus `scaler.UnclaimedReaper.Reap` | At-most-once blind guest mutation; provider-verified resolution before clearing `unknown_outcome`, ordered unclaimed cleanup |

## 1. GitHub Scale-Set and Webhook Inbox

Implementation: `tools/ra8ci/internal/github/guarded.go`, `tools/ra8ci/internal/github/controller.go`, `tools/ra8ci/internal/github/store_inbox.go`, `tools/ra8ci/internal/demand/webhook.go`, `tools/ra8ci/internal/demand/reconcile.go`, `tools/ra8ci/internal/store/github_inbox.go`, and `tools/ra8ci/internal/store/demand.go`.

- **Durable point**: `GuardedClient.GetMessage` normalizes each scale-set poll response (stripping bearer tokens and acquire URLs) and commits `(scale_set_id, session_id, message_id, payload)` to `github_scaleset_inbox` via `StoreInbox.Save` (`Store.SaveGitHubMessage`) alongside a `github.message.received` audit row before returning the message to the listener or permitting `GuardedClient.DeleteMessage`. For webhook deliveries, `demand.Webhook.ServeHTTP` commits `Store.RecordDemandEvent` into `demand_events` and `demand_deliveries` before returning HTTP `202 Accepted` (returning `503 Service Unavailable` on store failure so GitHub retries).
- **Crash window**: Process termination after `SaveGitHubMessage` commits and before `StoreInbox.MarkProcessed` (`Store.MarkGitHubMessageProcessed`) sets `processed_at` (including a crash immediately after `DeleteMessage` removes the message from GitHub's session queue or partway through `AcquireJobs` and `Handler.Process`) leaves the row in `github_scaleset_inbox` with `processed_at IS NULL`.
- **Guarantee**: At-least-once processing with idempotent replay and session-fenced acknowledgement. `SaveGitHubMessage` uses `ON CONFLICT DO NOTHING` and verifies PostgreSQL `jsonb` payload equality (`store.ErrConflict` on divergence). `GuardedClient.DeleteMessage` refuses to acknowledge unpersisted messages or sequence numbers recorded under an earlier session (`ErrForeignSessionAcknowledgement`). Downstream `scaler.Handler.Process` deduplicates reservations by `(scale_set_id, job_id)`, and `MarkGitHubMessageProcessed` locks the row `FOR UPDATE` and writes `github.message.processed` once.
- **Resume path**: Supervisor restart of the scale-set listener (`github.OpenController` / `github.ComposeControllerSession` / `github.ControllerSession.Run` calling `github.Controller.Run`). `Controller.Run` drains `StoreInbox.Pending` (`Store.ListPendingGitHubMessagesForScaleSet`, ordered by `received_at, session_id, message_id`) through `admit`, `AcquireJobs`, `Handler.Process`, and `MarkProcessed` before running startup `Reconcile` or polling `GetMessage`. Open webhook demand rows whose terminal delivery was missed are advanced by `demand.Reconciler.Pass` over `Store.ListOpenDemand`. Connectivity can be verified without consuming messages via `ra8ci github check`.

## 2. Local Offline Run Spool

Implementation: `tools/ra8ci/internal/spool/spool.go`, `tools/ra8ci/internal/syncclient/sync.go`, `tools/ra8ci/internal/server/offline.go`, `tools/ra8ci/internal/store/local_sync.go`, and `tools/ra8ci/sync.go`.

- **Durable point**: `Spool.Begin` / `Spool.BeginWithMetadata` and `Spool.Finish` write bounded JSON (< 1 MiB) to a temporary file inside the owner-only outbox (`0700` directory, `0600` file), call `file.Sync()`, close the descriptor, hard-link the immutable `started` or `finished` record into place via `os.Link`, unlink the temporary path, and sync the parent directory on POSIX filesystems. On upload, `Store.IngestLocalRun` commits `local_runs`, `local_run_steps`, and a `local_run.ingested` audit row in one advisory-locked transaction before returning `LocalRunReceipt`. Locally, `Spool.MarkSynced` persists a `synced` receipt record only after `syncclient.SyncPending` validates the returned `LocalRunID`, `LocalID`, and canonical `PayloadSHA256`.
- **Crash window**: A crash during local task execution leaves only a `started` record (and at most an unlinked or ignored `.ra8ci-*` temporary file). A crash after `Spool.Finish` links the `finished` record (including a crash or network drop after PostgreSQL commits `Store.IngestLocalRun` on `/v1/local-runs/sync` but before `Spool.MarkSynced` finishes writing the local `synced` receipt) leaves the `finished` record unretired in `Spool.Pending()`.
- **Guarantee**: Append-only local durability and permanent content-addressed server idempotency, never queuing CI dispatch. Unfinished `started` records are never uploaded by `Pending()` yet still count toward the `MaxUnsyncedRuns` (`256`) ceiling until cleaned up. Re-uploading an already-ingested `finished` record hits `LookupLocalRunReceipt` / `IngestLocalRun` on `(principal_id, local_id)`: matching `payload_sha256` returns the original `LocalRunReceipt` and records `local_run.replayed` without duplicating rows, while altered bytes fail closed with `store.ErrConflict`. Mismatched or truncated local `synced` receipts are ignored by `receiptRetiresRecord`.
- **Resume path**: Run `ra8ci sync`, which opens the default spool directory (`spool.Open`) and executes `syncclient.SyncPending` over HTTPS mTLS.

## 3. Board-Agent Local Generation State

Implementation: `tools/ra8ci/internal/boardagent/state.go`, `tools/ra8ci/internal/boardagent/agent.go`, `tools/ra8ci/board_agent_cli.go`, and `tools/ra8ci/internal/store/board.go`.

- **Durable point**: When `boardagent.Agent.Reconcile` observes a `GrantPending` board snapshot with `snapshot.Generation > localHighWater`, `FileHighWater.Advance` acquires the `.lock` file, verifies strict monotonicity (`ErrGenerationRollback` on regression), writes `schema_version=1`, `board_id`, and `high_water` to a `0600` temporary file, calls `temporary.Sync()`, closes it, atomically renames it over the state file (`os.Rename`), and syncs the parent directory before calling `ControlClient.AcknowledgeGrant`.
- **Crash window**: If the process crashes or loses connectivity after `FileHighWater.Advance` renames generation `G` into place and before `AcknowledgeGrant` commits on the control plane, local durable `high_water` equals `G` while the server remains in `GrantPending` at generation `G` (`AgentHighWater < G`), or (if the control-plane database was restored from an older backup) at a generation `< G`.
- **Guarantee**: Monotonic generation fencing with zero unrecorded hardware authority and fail-closed quarantine on state divergence. When the server is still `GrantPending` at generation `G`, `FileHighWater.Load` returns `G`, `Advance(G)` is an idempotent no-op, `Reconcile` completes `AcknowledgeGrant`, and `refreshDeadlineFence` seeds the local monotonic `board.DeadlineFence`. If the server regressed behind local `high_water` (`localHighWater > snapshot.Generation`) or claims an unrecorded generation (`localHighWater < snapshot.AgentHighWater`), `Reconcile` refuses to acknowledge or seed a fence and calls `ObserveAgentGeneration`, transitioning the board to `Quarantined` (`board.BoardQuarantined`) until operator neutral recovery.
- **Resume path**: Start `ra8ci board-agent` (`runBoardAgent`), which opens `FileHighWater` (`RA8CI_BOARD_AGENT_STATE_FILE`) and invokes `Agent.Run`, executing `Agent.Reconcile` immediately before entering its poll loop (`RA8CI_BOARD_AGENT_POLL_INTERVAL`, default `1s`).

## 4. Runner-VM Lifecycle Reconciliation

Implementation: `tools/ra8ci/internal/scaler/handler.go`, `tools/ra8ci/internal/scaler/lifecycle.go`, `tools/ra8ci/internal/scaler/unclaimed_reaper.go`, `tools/ra8ci/internal/scaler/guest_reconcile.go`, `tools/ra8ci/internal/provision/terraform_runner.go`, `tools/ra8ci/internal/store/runner_vms.go`, and `tools/ra8ci/internal/store/runner_vm_operations.go`.

- **Durable point**: Before any hypervisor or Terraform guest mutation (`clone`, `start`, `stop`, `destroy`), `scaler.Handler` commits a slot reservation via `Store.ReserveRunnerVM` (recording an immutable `CreationOperationID` and `UnclaimedDeadline`) and commits operation intent via `Store.BeginRunnerVMOperation`, atomically inserting an `unresolved` row into `runner_vm_operations` and setting `runner_vms.unknown_outcome = true`, `state` to the pending state (`cloning`, `starting`, `stopping`, or `deleting`), `generation = generation + 1`, and `current_operation_id = opID`. Terraform operations additionally persist plan digests (`RecordRunnerVMTerraformPlan`) and a one-way `terraform_apply_started_at` latch (`BeginRunnerVMTerraformApply`) before apply; Proxmox tasks bind returned task identifiers via `RecordRunnerVMUPID`. Acknowledgement is `Store.ResolveRunnerVMOperation`, which requires fresh, verified post-state evidence (`PostStateVerified = true`) to clear `unknown_outcome = false`.
- **Crash window**: Process death or timeout after `ReserveRunnerVM` or `BeginRunnerVMOperation` commits and before `ResolveRunnerVMOperation` commits leaves `runner_vms.unknown_outcome = true` (or leaves a reserved/running VM unclaimed past `unclaimed_deadline`).
- **Guarantee**: At-most-once blind guest mutation and fail-closed convergence. While `unknown_outcome = true`, `BeginRunnerVMOperation` returns `PriorRequestIssued = true` instead of issuing a second `Clone`, `Start`, `Stop`, or `Destroy`. `Provisioner.Reconcile` inspects the recorded Proxmox UPID, bound `RA8CI_RESERVATION`/`RA8CI_OPERATION` guest clone marker, or encrypted Terraform state plus live Proxmox guest status (`TerraformRunnerProvisioner.Reconcile` never re-executes `tofu apply`, resolving pre-apply crashes via `terraform_preflight` back to `FromState`). Reservations that expire without runner claim are torn down in strict order (`revoke_registration`, `destroy_guest`, `release_lease`, `abandon_attempt`) by `scaler.UnclaimedReaper.Reap`, and unaccounted pool guests are surfaced without blind deletion by `scaler.ReconcileObservedGuests`.
- **Resume path**: Scale-set listener startup (`github.Controller.Run`) invokes `scaler.Handler.Reconcile` immediately after inbox replay and every `15s` while idle, scanning `Store.ListUnresolvedRunnerVMs` and resolving each via `Provisioner.Reconcile` and `Store.ResolveRunnerVMOperation`. Replayed job messages encountering `vm.UnknownOutcome` also invoke `reconcileOne` inline before advancing lifecycle state, and `scaler.UnclaimedReaper.Reap` reclaims expired unclaimed reservations.

## Verification

Each queue's crash-between-write-and-acknowledgement contract is exercised by a dedicated restart test:

- GitHub inbox: `tools/ra8ci/internal/github/inbox_restart_contract_test.go` and `tools/ra8ci/internal/github/inbox_restart_contract_integration_test.go`
- Local offline spool: `tools/ra8ci/internal/syncclient/spool_restart_contract_test.go`
- Board-agent state: `tools/ra8ci/internal/boardagent/state_restart_contract_test.go`
- Runner-VM reconciliation: `tools/ra8ci/internal/scaler/reconcile_restart_contract_test.go` and `tools/ra8ci/internal/scaler/reconcile_restart_contract_integration_test.go`

Run both unit and PostgreSQL integration suites via:

```bash
just check
just check-integration
```
