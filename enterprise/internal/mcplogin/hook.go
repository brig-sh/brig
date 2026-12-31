// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package mcplogin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/enterprise/internal/login"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/wrap"
)

// planTimeout bounds the discovery of brig plan and brig info, which wait on
// the deployment only to show the server's address.
const planTimeout = 5 * time.Second

// leaseTimeout bounds the discovery for a server of a host lease. A run that
// holds a lease starts through an outage, so it does not wait on the
// deployment as long as a run whose own policy names the server does.
const leaseTimeout = 5 * time.Second

// The seams of Credential that the tests replace.
var (
	// signIn is brig login's sign-in. It is the one call of login.SignIn in
	// this package.
	signIn = login.SignIn
	// terminal reports whether a person can be asked: the question goes to
	// stderr and the answer comes from stdin, so both must be a terminal.
	terminal = func() bool { return wrap.IsTerminal(os.Stdin) && wrap.IsTerminal(os.Stderr) }
	// promptIn and promptOut are where the sign-in question is answered and
	// asked, and where the sign-in itself prints.
	promptIn  io.Reader = os.Stdin
	promptOut io.Writer = os.Stderr
	// say prints a warning as the run prints its own.
	say = wrap.Stderr.Say
)

// Credential is cli.Options.MCPCredential: the source of a run's nofire MCP
// servers. The source is the deployment brig login uses and the MCP server
// that deployment publishes. The broker gets the token from the brig
// installed beside it, as brig mcp-credential. Only those servers get the
// token.
//
// A login, when there is one, serves the servers even where a secretRef
// could. Without one, each server that names a secretRef keeps it, and only
// a server with none gets the source, since that server asks for a sign-in
// when the agent calls it; on a terminal Prepare offers the sign-in first,
// so that call works. When every nofire server names a secretRef and there
// is no login, Credential supplies nothing and nobody is asked. A server
// whose credential is granted at run time (credential.grant) gets no source
// and counts for nothing here: a run with only such servers asks nobody and
// reaches no deployment. Credential itself never asks: core
// calls it before the approval of a target, and Prepare only after.
//
// It serves the servers of the person's own policies. A server of a host
// lease is CredentialFor's: with no lease to name its deployment, Credential
// supplies nothing for one.
func Credential(ctx context.Context, run wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
	return CredentialFor(nil)(ctx, run)
}

// CredentialFor is Credential for a build that also hands a run the servers
// of a host lease. lease reports the deployment of the host record the run's
// lease was verified against, and false when the lease handed the run no
// server.
//
// A server of the lease gets the person's own sign-in to that deployment and
// to no other: the helper is named that deployment, so it reads the login
// stored for it and exchanges it there. The deployment brig login would use,
// from the environment or the default, is not consulted for such a server. A
// lease signed by one deployment could otherwise spend the person's sign-in
// to another. The person's own nofire servers go on as Credential serves
// them.
//
// A lease's server that cannot be served does not stop the run: the lease
// added it, and a run that holds a lease starts through an outage. It is
// reported as unserved, with the reason, and core leaves it out.
func CredentialFor(lease func() (deployment string, ok bool)) wrap.MCPCredential {
	return func(ctx context.Context, run wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
		own, leased := run, []string(nil)
		own.Servers = nil
		for _, sv := range run.Servers {
			switch {
			case sv.Preset != v1alpha1.MCPPresetNofire:
			case sv.Supplied:
				leased = append(leased, sv.Name)
			default:
				own.Servers = append(own.Servers, sv)
			}
		}
		out, err := ownCredential(ctx, own)
		if err != nil || len(leased) == 0 {
			return out, err
		}
		return leaseCredential(ctx, run, leased, lease, out), nil
	}
}

// loginUnread is what a run says when brig's secret store failed to answer
// for the login, with the store's own words.
func loginUnread(err error) string {
	return "the NOFire AI login could not be read from brig's secret store, so the nofire MCP server goes " +
		"without it: " + nofireauth.CleanLine(err.Error())
}

// leaseCredential adds to out the source of the lease's servers named names,
// or why they are unserved.
func leaseCredential(ctx context.Context, run wrap.MCPCredentialRun, names []string,
	lease func() (string, bool), out wrap.MCPCredentials) wrap.MCPCredentials {
	unserved := func(why string) wrap.MCPCredentials {
		if out.Unserved == nil {
			out.Unserved = map[string]string{}
		}
		for _, name := range names {
			out.Unserved[name] = why
		}
		return out
	}
	if lease == nil {
		return unserved("no host lease names the deployment to sign in at")
	}
	named, ok := lease()
	if !ok {
		return unserved("no host lease names the deployment to sign in at")
	}
	// The login is stored under the normalised URL, and the helper refuses
	// any other spelling. A host record holds that form.
	d, err := nofireauth.ParseDeployment(named)
	if err != nil || d.String() != named {
		return unserved("the deployment of the host lease is not one brig login signs in to")
	}
	ctx, cancel := context.WithTimeout(ctx, leaseTimeout)
	defer cancel()
	src, err := discover(ctx, d)
	if errors.As(err, new(unreachable)) {
		return unserved(d.String() + " could not be reached")
	}
	if err != nil {
		return unserved(err.Error())
	}
	if out.Sources == nil {
		out.Sources = map[string]wrap.MCPCredentialSource{}
	}
	for _, name := range names {
		out.Sources[name] = src
	}
	// As for a server of the person's with no secretRef: the server asks for
	// a sign-in when the agent calls it, and on a terminal Prepare offers it
	// first. A keychain that does not answer says nothing about the login,
	// and neither does a store that failed: the run says why the login was
	// not read and offers no sign-in, which would write to that store.
	tok, _, timedOut, _, storeErr := accessToken(d, login.KeyringWait)
	before := out.Prepare
	then := func(step func()) func(context.Context) error {
		return func(ctx context.Context) error {
			if before != nil {
				if err := before(ctx); err != nil {
					return err
				}
			}
			step()
			return nil
		}
	}
	switch {
	case tok != "" || timedOut || run.Preview:
	case storeErr != nil:
		out.Prepare = then(func() { say(loginUnread(storeErr)) })
	case !run.NoTerminal && terminal():
		out.Prepare = then(func() { offerSignIn(d) })
	case run.Verbosity >= wrap.Normal:
		out.Prepare = then(func() { say("the nofire MCP server will ask you to sign in; run brig login " + d.String()) })
	}
	return out
}

// ownCredential is the source of the nofire servers of the person's own
// policies, which are all of run's.
func ownCredential(ctx context.Context, run wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
	// names are the nofire servers, and bare those of them with no
	// secretRef, which have nothing but the login.
	var names, bare []string
	for _, sv := range run.Servers {
		if sv.Preset != v1alpha1.MCPPresetNofire {
			continue
		}
		// The policy says this server's credential is granted at run time,
		// on the broker's control socket. The login is not offered for it:
		// with a source, the broker would call the server as the person
		// signed in here, where the policy asked for a credential somebody
		// else places. Core drops a source for such a server too.
		if sv.Granted {
			continue
		}
		names = append(names, sv.Name)
		if sv.SecretRef == "" {
			bare = append(bare, sv.Name)
		}
	}
	fallback := len(bare) == 0
	if len(names) == 0 {
		return wrap.MCPCredentials{}, nil
	}
	if run.Preview {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, planTimeout)
		defer cancel()
	}
	d, _, err := nofireauth.ResolveDeployment("", os.Getenv(nofireauth.EnvURL))
	if err != nil {
		if fallback {
			return wrap.MCPCredentials{}, nil
		}
		return wrap.MCPCredentials{}, err
	}
	// A secretRef with no login to prefer to it serves the servers, so the
	// deployment is not asked: a run that has only a secretRef, such as one
	// in CI, must not reach the deployment or wait on it.
	tok, _, timedOut, _, storeErr := accessToken(d, login.KeyringWait)
	// A store that failed, such as a remote one that answered 403, is not a
	// person who never signed in: the run goes on as without a login, and
	// says why once it is admitted. Like a keychain that does not answer it
	// says nothing about the login, so no sign-in is offered: it would
	// write to the store that just failed.
	var warn func(context.Context) error
	if storeErr != nil && !run.Preview {
		msg := loginUnread(storeErr)
		warn = func(context.Context) error {
			say(msg)
			return nil
		}
	}
	if tok == "" && fallback {
		return wrap.MCPCredentials{Prepare: warn}, nil
	}
	src, err := discover(ctx, d)
	if err != nil {
		if fallback {
			return wrap.MCPCredentials{}, nil
		}
		// A preview must work offline, so it reports the server without a
		// login instead of failing. The run itself still stops here.
		if run.Preview && errors.As(err, new(unreachable)) {
			return wrap.MCPCredentials{}, nil
		}
		return wrap.MCPCredentials{}, err
	}
	// Without a login, a server with a secretRef keeps its secret.
	if tok == "" {
		names = bare
	}
	out := wrap.MCPCredentials{Sources: map[string]wrap.MCPCredentialSource{}}
	for _, name := range names {
		out.Sources[name] = src
	}
	// A keychain that does not answer says nothing about the login, so the
	// person is not asked to sign in: the helper reads the keychain again
	// when the broker needs the token.
	switch {
	case tok != "" || ((timedOut || storeErr != nil) && !fallback):
		out.Prepare = warn
	case run.Preview:
	case !run.NoTerminal && terminal():
		out.Prepare = func(context.Context) error {
			offerSignIn(d)
			return nil
		}
	case run.Verbosity >= wrap.Normal:
		out.Prepare = func(context.Context) error {
			say("the nofire MCP server will ask you to sign in; run brig login")
			return nil
		}
	}
	return out, nil
}

// discover is the login source for deployment d. It asks the deployment for
// its MCP server, and fails when there is none.
func discover(ctx context.Context, d nofireauth.Deployment) (wrap.MCPCredentialSource, error) {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	m, err := nofireauth.NewClient(d, buildinfo.Read().Version).Discover(ctx)
	if err != nil {
		return wrap.MCPCredentialSource{}, unreachable{err}
	}
	if m.MCPResource == "" {
		return wrap.MCPCredentialSource{}, fmt.Errorf("deployment %s does not publish an MCP server", d)
	}
	return wrap.MCPCredentialSource{Label: "NOFire AI login (" + d.String() + ")", URL: m.MCPResource,
		Args: []string{d.String()}}, nil
}

// unreachable is a deployment that did not answer discovery, as opposed to
// one that answered and publishes no MCP server.
type unreachable struct{ error }

func (u unreachable) Unwrap() error { return u.error }

// offerSignIn asks the person to sign in to d, and signs them in on a yes.
// Enter is a yes: the run named the server without a secret, so it means to
// use the login. Whatever the outcome, the run goes on, and the server asks
// again when the agent calls it.
func offerSignIn(d nofireauth.Deployment) {
	fmt.Fprintf(promptOut, "NOFire AI MCP needs a sign-in to %s. Sign in now? [Y/n] ", d)
	line, err := cli.ReadAnswer(promptIn)
	if err != nil && line == "" {
		// End of input is not an answer.
		fmt.Fprintln(promptOut)
		return
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "", "y", "yes":
	default:
		return
	}
	// The sign-in's error can say that a token it was issued must be
	// revoked, which the person must see.
	if err := signIn(promptOut, d); err != nil {
		say(err.Error())
	}
}
