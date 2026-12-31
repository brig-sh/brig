// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package mcplogin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/login"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/cli"
)

const (
	// verb is the command the broker runs; cmd/brig-broker names it too.
	verb = "mcp-credential"
	// runTimeout bounds one run, keychain and network together. It is below
	// the broker's 30 s limit on the helper, so the broker logs this
	// command's own error rather than a kill.
	runTimeout = 20 * time.Second
	// signInText is the action answer when only brig login can help.
	signInText = "Sign in to NOFire AI: run brig login on the host, then retry."
)

// accessToken is the token stored for a deployment; a test replaces it. It is
// the one call of login.AccessToken in this package.
var accessToken = login.AccessToken

// Commands is brig mcp-credential, for cli.Options. It is hidden, since the
// broker runs it and a person has no reason to, and telemetry does not count
// it.
func Commands() []cli.Command {
	return []cli.Command{{
		Verb:      verb,
		Run:       helperCmd,
		Hidden:    true,
		Uncounted: true,
	}}
}

// tokenAnswer and actionAnswer are the two lines the broker decodes.
type tokenAnswer struct {
	Token     string `json:"token"`
	ExpiresIn int64  `json:"expiresIn"`
}

type actionAnswer struct {
	Action string `json:"action"`
}

// helperCmd is brig mcp-credential <deployment> <url>. The deployment is the
// one argument the source names (see Credential), and the broker adds url. The deployment must
// be the normalised URL the login is stored under, as the broker was given
// it: a spelling brig would rewrite is refused before the keychain or the
// network, so the command never reads a login for a deployment it was not
// named. url is where the broker sends the token. The command exchanges only
// for the MCP server the deployment publishes, so a registration that names
// another URL gets no token derived from the login.
//
// No error quotes the deployment's words. A broken or hostile deployment
// can quote the login token back in any of them, and a scrub after the
// clipping that cleaning does can miss a token cut in two, so the broker
// log gets only which step failed. brig login on the host shows the rest.
func helperCmd(out io.Writer, args []string) error {
	if len(args) != 2 {
		return cli.Usagef("usage: brig %s <deployment URL> <MCP URL>", verb)
	}
	d, err := nofireauth.ParseDeployment(args[0])
	if err != nil {
		return cli.Usagef("%s: %v", verb, err)
	}
	if d.String() != args[0] {
		return cli.Usagef("%s: deployment %q is not in its normalised form %q", verb, args[0], d.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()

	// No token covers no login, an expired one and a trust store that was
	// not accepted at brig login: each is fixed only by brig login. A
	// keychain that does not answer is not: it can answer on the next try.
	// Nor is a store that failed, such as a remote one that answered 403:
	// brig login reads and writes the same store and would fail the same
	// way, so the error names the store's failure and not brig login.
	tok, _, timedOut, _, err := accessToken(d, login.KeyringWait)
	if timedOut {
		return fmt.Errorf("%s: the keychain did not answer within %v", verb, login.KeyringWait)
	}
	if err != nil {
		return fmt.Errorf("%s: the login could not be read from brig's secret store: %s", verb, nofireauth.CleanLine(err.Error()))
	}
	if tok == "" {
		return answer(out, actionAnswer{Action: signInText})
	}

	c := nofireauth.NewClient(d, buildinfo.Read().Version)
	m, err := c.Discover(ctx)
	if err != nil {
		return fmt.Errorf("%s: the discovery at %s failed; brig login on the host says why", verb, d)
	}
	if m.MCPResource == "" || args[1] != m.MCPResource {
		return fmt.Errorf("%s: %q is not the MCP server deployment %s publishes", verb, args[1], d)
	}
	g, err := c.Exchange(ctx, m, tok)
	switch {
	case errors.Is(err, nofireauth.ErrSignInInvalid):
		return answer(out, actionAnswer{Action: signInText})
	case errors.Is(err, nofireauth.ErrMCPOff):
		return fmt.Errorf("%s: deployment %s does not offer MCP sign-in", verb, d)
	case err != nil:
		return fmt.Errorf("%s: the token exchange at %s failed; its answer is not shown, since it can hold a token",
			verb, d)
	}
	return answer(out, tokenAnswer{Token: g.AccessToken, ExpiresIn: int64(g.ExpiresIn / time.Second)})
}

// answer writes v as the one JSON line the broker reads.
func answer(out io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("%s: %w", verb, err)
	}
	_, err = out.Write(append(b, '\n'))
	return err
}
