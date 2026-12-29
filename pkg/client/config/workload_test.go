// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/carabiner-dev/deadrop/pkg/client/credentials"
	"github.com/policylabs/signer/sts"
	"github.com/sigstore/sigstore/pkg/oauthflow"
)

type workloadProvider struct{ audience string }

func (p *workloadProvider) Provide(_ context.Context, audience string) (*oauthflow.OIDCIDToken, error) {
	p.audience = audience
	return &oauthflow.OIDCIDToken{RawString: "workload.identity.token"}, nil
}

// A workload with no stored identity exchanges its own token for the
// stash's, in one request that names no resource and no scope.
func TestWorkloadExchange(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv(credentials.DefaultCredentialsEnvVar, "")
	t.Setenv(credentials.IdentityEnvVar, credentials.IdentityWorkload)
	for _, name := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "SIGSTORE_ID_TOKEN"} {
		t.Setenv(name, "")
	}
	provider := &workloadProvider{}
	// Registered under a name that sorts nowhere special: it is asked
	// after the default providers, which find nothing here.
	sts.RegisterProvider("test-workload", provider)
	t.Cleanup(func() { sts.UnregisterProvider("test-workload", provider) })

	var form url.Values
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		requests++
		form = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		// A made-up token, written as it goes on the wire.
		if _, err := io.WriteString(w, `{"access_token":"the.stash.token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`); err != nil {
			t.Errorf("writing the token response: %v", err)
		}
	}))
	defer srv.Close()

	cfg := &Config{BaseURL: "https://stash.example.test/v1", AuthServer: srv.URL, UseCredentialsManager: true}
	ctx := context.Background()
	if err := cfg.InitializeCredentialsManager(ctx, ""); err != nil {
		t.Fatal(err)
	}
	token, err := cfg.GetToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if token != "the.stash.token" {
		t.Errorf("token = %q", token)
	}
	if provider.audience != srv.URL {
		t.Errorf("the workload's token was minted for %q, want the auth server", provider.audience)
	}
	if got := form.Get("subject_token"); got != "workload.identity.token" {
		t.Errorf("subject_token = %q", got)
	}
	if got := form["audience"]; len(got) != 1 || got[0] != "https://stash.example.test" {
		t.Errorf("audience = %v", got)
	}
	if form.Has("resource") || form.Get("scope") != "" {
		t.Errorf("a workload asked for resource %v scope %q", form["resource"], form.Get("scope"))
	}

	// Asked again it is the token in memory; nothing is on disk for
	// another process to pick up.
	if _, err := cfg.GetToken(ctx); err != nil || requests != 1 {
		t.Errorf("second token: %v after %d exchanges", err, requests)
	}
	other := &Config{BaseURL: cfg.BaseURL, AuthServer: srv.URL, UseCredentialsManager: true}
	if _, err := other.GetToken(ctx); err != nil || requests != 2 {
		t.Errorf("another client: %v after %d exchanges, want its own", err, requests)
	}
}
