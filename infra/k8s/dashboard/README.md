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

## Standalone (Non-Kubernetes) Reverse-Proxy Deployment

You do not need Kubernetes, Traefik, or Authentik to serve the read-only fleet
dashboard on a single Linux host. Keep `ra8-ci` bound to mTLS (`:8443`), mint a
dedicated `observer` client certificate, register its SHA-256 fingerprint in
PostgreSQL, and front `/dashboard/` with Caddy or Nginx.

### 1. Register the Observer Client Certificate

```sh
FINGERPRINT="$(openssl x509 -in /etc/ra8-ci/dashboard-observer.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
```

Insert the principal and read-only `observer` grant in PostgreSQL:

```sql
INSERT INTO api_principals (id, kind, cert_sha256, active)
VALUES ('dashboard-observer', 'human', '<64-hex-sha256>', true)
ON CONFLICT (id) DO NOTHING;

INSERT INTO api_grants (principal_id, repository, role)
VALUES ('dashboard-observer', '*', 'observer')
ON CONFLICT DO NOTHING;
```

### 2. Minimal Caddy Example (`/etc/caddy/Caddyfile`)

```caddyfile
dashboard.example.invalid {
    basic_auth {
        operator $2a$14$<bcrypt-hash-from-caddy-hash-password>
    }

    @dashboard {
        method GET HEAD
        path /dashboard /dashboard/*
    }

    handle @dashboard {
        reverse_proxy https://127.0.0.1:8443 {
            transport http {
                tls_server_name ra8ci-plane.lab.internal
                tls_trusted_ca_certs /etc/ra8-ci/ca.crt
                tls_client_auth /etc/ra8-ci/dashboard-observer.crt /etc/ra8-ci/dashboard-observer.key
            }
        }
    }

    handle {
        respond 404
    }
}
```

### 3. Minimal Nginx Example (`/etc/nginx/sites-available/ra8ci-dashboard`)

```nginx
server {
    listen 443 ssl http2;
    server_name dashboard.example.invalid;

    ssl_certificate     /etc/ssl/ra8ci-dashboard/fullchain.pem;
    ssl_certificate_key /etc/ssl/ra8ci-dashboard/privkey.pem;
    server_tokens off;

    auth_basic "RA8 CI Fleet Dashboard";
    auth_basic_user_file /etc/nginx/.htpasswd-ra8ci-dashboard;

    location /dashboard/ {
        limit_except GET HEAD {
            deny all;
        }
        proxy_pass https://127.0.0.1:8443;
        proxy_ssl_server_name on;
        proxy_ssl_name ra8ci-plane.lab.internal;
        proxy_ssl_trusted_certificate /etc/ra8-ci/ca.crt;
        proxy_ssl_certificate /etc/ra8-ci/dashboard-observer.crt;
        proxy_ssl_certificate_key /etc/ra8-ci/dashboard-observer.key;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_connect_timeout 5s;
        proxy_read_timeout 30s;
    }

    location / {
        return 404;
    }
}
```
