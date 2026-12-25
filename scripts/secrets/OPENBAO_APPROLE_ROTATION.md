# OpenBao AppRole `secret_id` Rotation Runbook

Keep OpenBao AppRole `secret_id` values bounded (default `30d` TTL) and rotate
before the remaining TTL drops below `7d`. Never print, paste, or commit a
`secret_id` or Vault token.

## 1. Check Remaining TTL

Run `ra8-ci doctor` with the operator-owned `0600` credential paths set:

```sh
RA8_CI_OPENBAO_ADDR="https://<openbao-host>:8200" \
RA8_CI_OPENBAO_ROLE="<role-name>" \
RA8_CI_OPENBAO_CA_FILE="/etc/ra8-ci/openbao-ca.pem" \
RA8_CI_OPENBAO_SECRET_ID_ACCESSOR_FILE="/etc/ra8-ci/secret-id-accessor" \
RA8_CI_OPENBAO_TOKEN_FILE="/etc/ra8-ci/lookup-token" \
ra8-ci doctor --json
```

Alternatively, supply `RA8_CI_OPENBAO_ROLE_ID_FILE` and
`RA8_CI_OPENBAO_SECRET_ID_FILE` (without `TOKEN_FILE`) so `doctor` performs a
short-lived AppRole login, queries `/v1/auth/approle/role/<role>/secret-id/lookup`,
and revokes the token immediately afterward.

Alert thresholds (via `engine/internal/provision.LookupAppRoleSecretIDStatus`):

- `fresh`: remaining TTL `>= 7d` (override with `RA8_CI_OPENBAO_WARN_THRESHOLD`)
- `expiring`: `0 < remaining < 7d` -- schedule rotation immediately
- `expired`: remaining `<= 0` or HTTP `404` -- rotate immediately

## 2. Mint Replacement `secret_id`

Using an admin token in a restricted shell (never shell history):

```sh
bao write -f -field=secret_id "auth/approle/role/<role-name>/secret-id" ttl=720h \
  | install -m 0600 /dev/stdin /etc/ra8-ci/secret_id.new
```

Record the replacement `secret_id_accessor` (non-secret) in
`/etc/ra8-ci/secret-id-accessor.new` with mode `0600` so subsequent TTL checks
do not need to transmit `secret_id`.

## 3. Atomically Swap & Verify

1. Confirm no irreversible Terraform apply is in flight.
2. Move `/etc/ra8-ci/secret_id.new` into place (`mv -f`) and update
   `/etc/ra8-ci/secret-id-accessor` if used.
3. Re-run `ra8-ci doctor --json` and confirm `openbao_secret_id_ttl` reports
   `PASS` with `> 7d` remaining.
4. For the Proxmox lab runtime, also follow the Proxmox token rotation notes in
   `infra/terraform/SECURITY.md`.

## 4. Destroy Superseded `secret_id`

Once the controller and all consumers have loaded the new `secret_id`, revoke
the old accessor so it cannot be reused:

```sh
bao write "auth/approle/role/<role-name>/secret-id-accessor/destroy" \
  secret_id_accessor="<old-accessor>"
```

## Proxmox Orphan Reaper Timer

Reference systemd units for periodic dry-run reporting live at
`infra/proxmox/ra8ci-proxmox-reap.service` and
`infra/proxmox/ra8ci-proxmox-reap.timer` (installed alongside
`scripts/dev/proxmox_lab_orphans.py`).
