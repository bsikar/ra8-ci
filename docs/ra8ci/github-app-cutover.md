# GitHub App Outbound Scale-Set Cutover

`ra8ci` integrates with GitHub Actions using outbound `actions/scaleset` long-polling and outbound REST check-run publishing/reconciliation (`ra8ci github reconcile`). No inbound webhook endpoint, reverse proxy, or public tunnel is required.

## 1. GitHub App UI Registration Checklist

Create a dedicated GitHub App under the owner account (`https://github.com/settings/apps/new`) with:

- **GitHub App name**: `ra8ci-lab-controller` (or unique owner-scoped name)
- **Homepage URL**: `https://github.com/bsikar/ra8ci`
- **Webhook**:
  - **Active**: **Unchecked (`OFF`)**
- **Repository permissions**:
  - `Administration`: **Read & write** (self-hosted runner / scale-set registration and JIT tokens)
  - `Actions`: **Read-only** (workflow run metadata resolution and reconciliation)
  - `Checks`: **Read & write** (shadow and authoritative check-run publishing)
  - `Metadata`: **Read-only** (mandatory)
- **Subscribe to events**: None checked
- **Where can this GitHub App be installed?**: Only on this account (`bsikar`)

After creation:

1. Generate and download one PEM private key and install it owner-only (`0600`) outside git (never store it in `.env`, the repo, or shell history).
2. Install the App onto the target test repository/repositories and record the numeric **App Client ID** and **Installation ID**.
3. Create or record the numeric **Scale Set ID** (`RA8CI_GITHUB_SCALE_SET_ID`) via GitHub Enterprise/Org/Repo runner scale-set configuration.

## 2. Controller Environment Contract

Export all seven required scale-set variables on the controller before invoking `ra8ci github` scale-set commands:

```bash
export RA8CI_GITHUB_CONFIG_URL="https://github.com/bsikar/ra8ci"
export RA8CI_GITHUB_APP_CLIENT_ID="<app-client-id>"
export RA8CI_GITHUB_INSTALLATION_ID="<installation-id>"
export RA8CI_GITHUB_PRIVATE_KEY_FILE="/etc/ra8ci/github-app.pem"
export RA8CI_GITHUB_OWNER="bsikar"
export RA8CI_GITHUB_SCALE_SET_ID="<scale-set-id>"
export RA8CI_GITHUB_MAX_RUNNERS="1"
```

Keep `RA8CI_GITHUB_MAX_RUNNERS="1"` on single-host `pve1` deployments (`i5-12600K`) so disposable VM capacity (`9020..9039` in pool `ra8-tf-lab`) does not oversubscribe host cores alongside persistent infrastructure guests.

## 3. Cutover Verification Sequence

1. Verify outbound GitHub App authentication and scale-set session establishment without consuming queued jobs:

   ```bash
   ra8ci github check
   ```

2. Verify shadow check-run correspondence coverage against the catalog:

   ```bash
   ra8ci github shadow
   ```

3. Sweep expired unclaimed reservations safely in order (`revoke_registration`, `destroy_guest`, `release_lease`, `abandon_attempt`):

   ```bash
   ra8ci github reap-unclaimed
   ```

4. Run a dry-run orphan scan if any Proxmox lab guests were stranded without `.tfstate`:

   ```bash
   python3 scripts/dev/proxmox_lab_manage.py sweep-orphans --dry-run
   ```
