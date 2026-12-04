// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package nofireauth_test

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth/fakeas"
)

const mcpResource = "https://mcp.example.com/mcp"

// login signs in against s and returns the client, the metadata and the login token.
func login(t *testing.T, s *fakeas.Server) (*nofireauth.Client, nofireauth.Metadata, string) {
	t.Helper()
	c := client(t, s.URL)
	m, err := c.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := nofireauth.DeviceFlow{Client: c, Meta: m, Out: &bytes.Buffer{}, Sleep: func(context.Context, time.Duration) error { return nil }}
	g, err := f.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c, m, g.AccessToken
}

func TestExchangeSendsContract(t *testing.T) {
	s := start(t, fakeas.Options{MCPResource: mcpResource})
	c, m, tok := login(t, s)
	g, err := c.Exchange(context.Background(), m, tok)
	if err != nil {
		t.Fatal(err)
	}
	if g.AccessToken == "" || g.AccessToken == tok || g.ExpiresIn <= 0 {
		t.Errorf("grant = %+v", g)
	}
	if !slices.Equal(s.MCPIssued(), []string{g.AccessToken}) {
		t.Errorf("mcp issued = %q", s.MCPIssued())
	}
	forms := s.Exchanges()
	if len(forms) != 1 {
		t.Fatalf("exchanges = %v", forms)
	}
	want := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":          {"brig"},
		"subject_token":      {tok},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"scope":              {"mcp"},
		"resource":           {mcpResource},
	}
	if forms[0].Encode() != want.Encode() {
		t.Errorf("form = %v, want %v", forms[0], want)
	}
	// The fake refuses an exchange that carries an Authorization header, so
	// the success above also shows there was none.
}

func TestExchangeRevokedSubject(t *testing.T) {
	s := start(t, fakeas.Options{MCPResource: mcpResource})
	c, m, tok := login(t, s)
	// Revoke the login the way the dashboard would.
	if err := c.Revoke(context.Background(), m, tok); err != nil {
		t.Fatal(err)
	}
	_, err := c.Exchange(context.Background(), m, tok)
	if !errors.Is(err, nofireauth.ErrSignInInvalid) {
		t.Fatalf("err = %v, want ErrSignInInvalid", err)
	}
	if strings.Contains(err.Error(), tok) {
		t.Errorf("error contains the subject token: %q", err)
	}
	if len(s.MCPIssued()) != 0 {
		t.Errorf("mcp token issued for a revoked subject")
	}
}

func TestExchangeRefusesUnknownAndMCPSubject(t *testing.T) {
	s := start(t, fakeas.Options{MCPResource: mcpResource})
	c, m, tok := login(t, s)
	if _, err := c.Exchange(context.Background(), m, "not-issued"); !errors.Is(err, nofireauth.ErrSignInInvalid) {
		t.Errorf("unknown subject: err = %v", err)
	}
	g, err := c.Exchange(context.Background(), m, tok)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Exchange(context.Background(), m, g.AccessToken)
	if !errors.Is(err, nofireauth.ErrSignInInvalid) {
		t.Errorf("mcp token as subject: err = %v", err)
	}
}

func TestExchangeMCPOff(t *testing.T) {
	s := start(t, fakeas.Options{})
	c, m, tok := login(t, s)
	before := len(s.Requests())
	if _, err := c.Exchange(context.Background(), m, tok); !errors.Is(err, nofireauth.ErrMCPOff) {
		t.Fatalf("err = %v, want ErrMCPOff", err)
	}
	if got := len(s.Requests()); got != before {
		t.Errorf("Exchange sent %d requests without an MCPResource", got-before)
	}

	// A server that offers the resource in its metadata but then answers
	// unsupported_grant_type, as one does when MCP sign-in was switched off
	// after Brig read the metadata.
	m.MCPResource = mcpResource
	if _, err := c.Exchange(context.Background(), m, tok); !errors.Is(err, nofireauth.ErrMCPOff) {
		t.Errorf("unsupported_grant_type: err = %v, want ErrMCPOff", err)
	}
}

func TestExchangeServerErrorIsTryLater(t *testing.T) {
	s := start(t, fakeas.Options{MCPResource: mcpResource, ExchangeStatus: 500})
	c, m, tok := login(t, s)
	_, err := c.Exchange(context.Background(), m, tok)
	if err == nil {
		t.Fatal("Exchange succeeded on a 500")
	}
	if errors.Is(err, nofireauth.ErrSignInInvalid) || errors.Is(err, nofireauth.ErrMCPOff) {
		t.Errorf("err = %v, a 500 must not read as a bad sign-in or MCP off", err)
	}
	if strings.Contains(err.Error(), tok) {
		t.Errorf("error contains the subject token: %q", err)
	}
}

// Brig does not take an exchanged lifetime beyond MaxMCPLifetime on the
// deployment's word.
func TestExchangeClampsTheLifetime(t *testing.T) {
	s := start(t, fakeas.Options{MCPResource: mcpResource, MCPExpiresIn: 30 * 24 * 3600})
	c, m, tok := login(t, s)
	g, err := c.Exchange(context.Background(), m, tok)
	if err != nil {
		t.Fatal(err)
	}
	if g.ExpiresIn != nofireauth.MaxMCPLifetime {
		t.Errorf("lifetime = %v, want it clamped to %v", g.ExpiresIn, nofireauth.MaxMCPLifetime)
	}
}
