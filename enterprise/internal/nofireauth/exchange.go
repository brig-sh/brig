// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package nofireauth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// ErrSignInInvalid means the deployment refused the login token as the subject
// of an exchange: it is revoked, expired or not one the deployment issued.
// Only brig login fixes it.
var ErrSignInInvalid = errors.New("the Brig sign-in is not valid")

// MaxMCPLifetime is the longest lifetime Brig gives an exchanged token. The
// deployment caps it too; Brig does not take a longer one on its word.
const MaxMCPLifetime = 7 * 24 * time.Hour

// ErrMCPOff means the deployment does not offer MCP sign-in.
var ErrMCPOff = errors.New("the deployment does not offer MCP sign-in")

// Exchange trades the login token for an mcp token bound to m.MCPResource
// (RFC 8693). The mcp token reaches the MCP server only, so a leak from the
// sandbox does not expose the login. No Authorization header is sent: the
// subject token is the credential, and brig is a public client.
//
// An error is ErrSignInInvalid or ErrMCPOff when the deployment says so; any
// other error, such as a 5xx, means try again later.
func (c *Client) Exchange(ctx context.Context, m Metadata, loginToken string) (Grant, error) {
	if m.MCPResource == "" {
		return Grant{}, fmt.Errorf("%w: %s", ErrMCPOff, c.d)
	}
	g, err := c.requestToken(ctx, m, url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":          {"brig"},
		"subject_token":      {loginToken},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"scope":              {"mcp"},
		"resource":           {m.MCPResource},
	})
	var oe *oauthError
	if !errors.As(err, &oe) {
		if err == nil && g.ExpiresIn > MaxMCPLifetime {
			g.ExpiresIn = MaxMCPLifetime
		}
		return g, err
	}
	switch oe.code {
	case "invalid_grant":
		return Grant{}, fmt.Errorf("%w: %s", ErrSignInInvalid, Clean(c.d, oe.description))
	case "unsupported_grant_type":
		return Grant{}, fmt.Errorf("%w: %s", ErrMCPOff, Clean(c.d, oe.description))
	}
	return Grant{}, err
}
