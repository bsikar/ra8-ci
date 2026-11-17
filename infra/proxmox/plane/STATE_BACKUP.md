# Local state-store recovery

Keep one nightly Proxmox vzdump backup of SeaweedFS CT 9102 on approved
pve1-local backup storage. This covers loss of OpenTofu inventory when
managed guests and the local backup storage survive.

Before scheduling, verify local backup storage supports the container's
state-bearing volumes, that vzdump includes those volumes, and that the
OpenTofu state encryption key is recoverable independently of the container.
Use the Proxmox backup scheduler with snapshot mode and keep-last=1. Verify a
successful backup and a restore to a disposable isolated CT before relying on
the schedule. Inspect the restored state with the existing OpenTofu key and
confirm the expected resource addresses before reconnecting any writers.
