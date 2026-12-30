// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/provision"
)

func TestCheckOpenBaoSecretIDTTL(t *testing.T) {
	baseEnv := map[string]string{
		"RA8_CI_OPENBAO_ADDR":           "https://127.0.0.1:8200",
		"RA8_CI_OPENBAO_ROLE":           "ra8-ci-controller",
		"RA8_CI_OPENBAO_CA_FILE":        "/etc/ra8-ci/ca.pem",
		"RA8_CI_OPENBAO_SECRET_ID_FILE": "/etc/ra8-ci/secret_id",
		"RA8_CI_OPENBAO_TOKEN_FILE":     "/etc/ra8-ci/token",
	}
	mapEnv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	t.Run("unconfigured_skips", func(t *testing.T) {
		chk := checkOpenBaoSecretIDTTL(context.Background(), mapEnv(nil), nil)
		if chk.Status != "SKIP" {
			t.Fatalf("status = %q, want SKIP", chk.Status)
		}
	})

	t.Run("partial_warns", func(t *testing.T) {
		chk := checkOpenBaoSecretIDTTL(context.Background(), mapEnv(map[string]string{
			"RA8_CI_OPENBAO_ADDR": "https://127.0.0.1:8200",
		}), nil)
		if chk.Status != "WARN" || !strings.Contains(chk.Detail, "RA8_CI_OPENBAO_ROLE") {
			t.Fatalf("unexpected check: %+v", chk)
		}
	})

	t.Run("fresh_passes", func(t *testing.T) {
		exp := time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC)
		chk := checkOpenBaoSecretIDTTL(context.Background(), mapEnv(baseEnv), func(context.Context, provision.AppRoleSecretIDTTLConfig) (provision.AppRoleSecretIDStatus, error) {
			return provision.AppRoleSecretIDStatus{
				RoleName:      "ra8-ci-controller",
				State:         provision.AppRoleSecretIDFresh,
				ExpiresAt:     exp,
				Remaining:     20 * 24 * time.Hour,
				WarnThreshold: provision.DefaultAppRoleSecretIDWarnThreshold,
			}, nil
		})
		if chk.Status != "PASS" {
			t.Fatalf("unexpected check: %+v", chk)
		}
	})

	t.Run("expiring_warns", func(t *testing.T) {
		chk := checkOpenBaoSecretIDTTL(context.Background(), mapEnv(baseEnv), func(context.Context, provision.AppRoleSecretIDTTLConfig) (provision.AppRoleSecretIDStatus, error) {
			return provision.AppRoleSecretIDStatus{
				RoleName:      "ra8-ci-controller",
				State:         provision.AppRoleSecretIDExpiring,
				Remaining:     48 * time.Hour,
				WarnThreshold: provision.DefaultAppRoleSecretIDWarnThreshold,
			}, nil
		})
		if chk.Status != "WARN" || !strings.Contains(chk.Detail, "expiring") {
			t.Fatalf("unexpected check: %+v", chk)
		}
	})

	t.Run("expired_404_fails", func(t *testing.T) {
		chk := checkOpenBaoSecretIDTTL(context.Background(), mapEnv(baseEnv), func(context.Context, provision.AppRoleSecretIDTTLConfig) (provision.AppRoleSecretIDStatus, error) {
			return provision.AppRoleSecretIDStatus{
				RoleName:      "ra8-ci-controller",
				State:         provision.AppRoleSecretIDExpired,
				WarnThreshold: provision.DefaultAppRoleSecretIDWarnThreshold,
				HTTPStatus:    404,
			}, nil
		})
		if chk.Status != "FAIL" || !strings.Contains(chk.Detail, "404") {
			t.Fatalf("unexpected check: %+v", chk)
		}
	})

	t.Run("expired_ttl_fails", func(t *testing.T) {
		chk := checkOpenBaoSecretIDTTL(context.Background(), mapEnv(baseEnv), func(context.Context, provision.AppRoleSecretIDTTLConfig) (provision.AppRoleSecretIDStatus, error) {
			return provision.AppRoleSecretIDStatus{
				RoleName:      "ra8-ci-controller",
				State:         provision.AppRoleSecretIDExpired,
				Remaining:     -5 * time.Minute,
				WarnThreshold: provision.DefaultAppRoleSecretIDWarnThreshold,
			}, nil
		})
		if chk.Status != "FAIL" || !strings.Contains(chk.Detail, "EXPIRED") {
			t.Fatalf("unexpected check: %+v", chk)
		}
	})
}
