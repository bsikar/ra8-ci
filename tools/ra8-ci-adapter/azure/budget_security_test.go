// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
)

type staticTokenCred struct {
	token string
}

func (c staticTokenCred) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: c.token, ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestARMBudgetClientRefusesRedirectsAndNeverLeaksBearerToken(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	api := newARMBudgetClient(staticTokenCred{token: "arm-secret-bearer"})
	arm, ok := api.(*armBudgetClient)
	if !ok {
		t.Fatalf("expected *armBudgetClient, got %T", api)
	}
	arm.baseURL = redirector.URL

	_, err := arm.GetBudget(context.Background(), "sub-test", "budget-test")
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("GetBudget err = %v, want HTTP 302 refusal", err)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("ARM budget client followed redirect %d time(s)", got)
	}
}
