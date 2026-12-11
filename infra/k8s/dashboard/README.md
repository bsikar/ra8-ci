# Kubernetes + Authentik Deployment (`infra/k8s/dashboard/`)

Exposes the strictly read-only `ra8-ci` fleet dashboard (`/dashboard/` on the
control plane's existing `:8443` mTLS listener) through Traefik behind
Authentik ForwardAuth with zero extra container images and zero additional
plane firewall ports.

## Defense-in-Depth Layers

1. **Authentik ForwardAuth** on Traefik blocks unauthenticated browser/API
   requests (302 redirect to Authentik login) before any request reaches the
   control plane.
2. **End-to-End mTLS (`ServersTransport`)** authenticates Traefik to
   `ra8-ci.service:8443` using a dedicated `observer`-only client certificate
   registered in `api_principals` + `api_grants` (`role='observer'`), which is
   strictly denied `PermissionSubmit` and `PermissionTerraformState`.
3. **Read-Only HTTP Handler**: `/dashboard/*` rejects all non-`GET`/`HEAD`
   methods (`405 Method Not Allowed`), enforces strict `script-src 'self'` CSP,
   and decodes only allowlisted non-secret configuration fields.

## Deployment Steps

1. Configure `RA8_CI_DASHBOARD_CONFIG_DIR=/etc/ra8-ci` (and optionally
   `RA8_CI_DASHBOARD_ENABLE_PROBES=true` and `RA8_CI_DASHBOARD_GITHUB_OWNER=<owner>`)
   in `/etc/ra8-ci/ra8-ci.env` on the control plane host.
2. Issue a dedicated client certificate signed by the plane client CA and
   register its SHA-256 fingerprint in PostgreSQL (`api_principals` kind
   `human`, `api_grants` role `observer`).
3. Create the Kubernetes namespace and TLS secrets (never commit keys):
   ```bash
   kubectl apply -f namespace.yaml
   kubectl -n ra8ci-dashboard create secret generic ra8ci-plane-ca \
     --from-file=ca.crt=/path/to/plane-ca.crt
   kubectl -n ra8ci-dashboard create secret tls ra8ci-dashboard-client-tls \
     --cert=/path/to/dashboard-observer.crt \
     --key=/path/to/dashboard-observer.key
   ```
4. Copy `service-endpoints.example.yaml` and `ingress.example.yaml` to
   operator-private files with your plane API IP, `serverName`, and hostnames,
   then apply `serverstransport.yaml`, `middlewares.yaml`, and your site files.
