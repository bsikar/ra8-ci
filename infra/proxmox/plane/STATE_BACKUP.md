# State-store recovery posture

Scheduled Proxmox `vzdump` backups and isolated-CT restore drills for
SeaweedFS `CT 9102` are retired (`RA8CI-113`).

Disposable runner VMs store encrypted OpenTofu state in `VM 9100` PostgreSQL
(`runner_vm_terraform_states`), not in `CT 9102`. `CT 9102` holds only the
audit-only `ra8ci-service/development.tfstate` import for `VM 9100`, which
`ra8-ci.service` does not read at runtime.

If `CT 9102` is lost while `pve1` and `VM 9100` survive, `VM 9100` continues
serving normally. Rebuild `CT 9102` via `ra8ci_plane_state.py` and, if
OpenTofu drift-audit state is needed again, perform a fresh offline import of
`VM 9100` with `infra/terraform/service_import.py`.
