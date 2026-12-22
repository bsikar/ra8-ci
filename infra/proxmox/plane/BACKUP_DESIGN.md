# Plane recovery

The control-plane VM (`ra8ci-plane`), state container (`CT 9102`), and runner
templates are rebuildable from version-controlled configuration. Off-host NAS
exports, PostgreSQL archive/backup schedules, restore drills, and scheduled
`CT 9102` `vzdump` jobs are retired (`RA8CI-113`).

When rebuilding the control-plane VM from scratch while `pve1` survives:

1. Reclaim any pre-loss disposable `ra8-lab-ci-*` (`9020-9039` and `9021`)
   guests in Proxmox pool `ra8-tf-lab` and any idle `ra8_lab_ci_*` nftables
   tables on `pve1` before re-enabling dispatch.
2. Converge the control-plane VM with `infra/ansible/ra8ci-service/site.yml`
   (`archive_mode = 'off'`).
3. Reconcile or reset `ra8ci board-agent` local high-water state and board
   quarantine on `star` before HIL dispatch (a fresh database starts at
   generation `0` and quarantines any board whose local `high_water` exceeds
   server state), then rerun interrupted CI jobs.

If OpenBao is also rebuilt from scratch, preserve the distinct AppRole policy
contract: `terraform-proxmox-read` (`secret/terraform/proxmox-lab`) keeps the
`default` policy for `auth/token/lookup-self` and `revoke-self`, whereas the
plane's `ra8ci-service` role (`kv/data/infra/ra8ci-service/development/proxmox`)
uses `no_default_policy=true` exact KV read.

State-store posture for `CT 9102` is in [STATE_BACKUP.md](STATE_BACKUP.md).
