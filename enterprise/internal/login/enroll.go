// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package login

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/buildinfo"
)

var (
	// openHostStore opens the keychain service that holds host records; tests
	// replace it.
	openHostStore = hostlease.OpenStore
	// hostDeps is what enrollment reads from the host; tests replace it.
	// forgetLeases deletes the stored lease and floors of a deployment; tests
	// replace it, so none of them reads the state directory of whoever runs them.
	forgetLeases = hostlease.ForgetLeases
	hostDeps     = func() hostlease.Deps {
		return hostlease.Deps{Hostname: hostlease.HostName, Version: buildinfo.Read().Version}
	}
)

// enrollHost enrolls this host with d after a successful sign-in and keeps the
// record. trust is the SSL_CERT_FILE and SSL_CERT_DIR the person accepted at
// this login, which the record keeps so the reporting agent never reads the
// sign-in to learn them. It never fails the login: every outcome is one line on
// out, and the sign-in stays whatever the server answers, so a server without
// the route does not break brig login. No line holds the token or the host key.
func enrollHost(ctx context.Context, out io.Writer, d nofireauth.Deployment, token string, trust map[string]string) {
	skip := func(why string) {
		fmt.Fprintf(out, "Host enrollment skipped: %s. You are still signed in.\n", nofireauth.CleanLine(why))
	}
	store, err := openHostStore()
	if err != nil {
		skip("the host record needs a keychain: " + err.Error())
		return
	}
	rec, err := hostlease.Enroll(ctx, hostDeps(), d, token)
	switch {
	case errors.Is(err, hostlease.ErrRevoked):
		// A revoked enrollment leaves a marker, not a gap: with no record the
		// next run would start as if this host were not enrolled.
		if merr := hostlease.MarkRevoked(store, d.String(), time.Now()); merr != nil {
			fmt.Fprintf(out, "Cannot record the revocation for %s: %s\n", d, nofireauth.CleanLine(merr.Error()))
		}
		fmt.Fprintf(out, "%s revoked this machine's enrollment, so this host does not report to it. You are still signed in, but a run on this host will not start until it is restored. Ask an administrator of %s to restore it.\n", d, d)
		return
	case errors.Is(err, hostlease.ErrSignInInvalid):
		skip(d.String() + " did not accept the new sign-in for host enrollment")
		return
	case err != nil:
		skip(err.Error())
		return
	}
	// The trust store the person accepted is kept with the record, so the agent
	// can refuse to report when the environment's trust store is not this one.
	if len(trust) > 0 {
		rec.Trust = trust
	}
	if err := store.Save(rec); err != nil {
		if errors.Is(err, hostlease.ErrSigningKeyChanged) {
			fmt.Fprintf(out, "The server's signing key changed, so the host record for %s was kept as it was. To trust the new key, run brig logout %s, then brig login %s.\n", d, d, d)
			return
		}
		skip("cannot keep the host record: " + err.Error())
		return
	}
	fmt.Fprintf(out, "Host %s now reports to %s.\n", nofireauth.CleanLine(rec.Host), d)
}

// forgetHost deletes the host record of d. A record that is not there is fine.
func forgetHost(out io.Writer, d nofireauth.Deployment) {
	if err := forgetLeases(d.String()); err != nil {
		fmt.Fprintf(out, "Cannot remove the stored lease for %s: %s. Delete the files of its deployment from the host directory of brig's state directory yourself.\n", d, nofireauth.CleanLine(err.Error()))
	}
	store, err := openHostStore()
	if err != nil {
		return
	}
	if err := store.Delete(d.String()); err != nil && !errors.Is(err, hostlease.ErrNotFound) {
		fmt.Fprintf(out, "Cannot remove the host record for %s from the keychain: %s. Delete the \"brig host\" item for it yourself.\n", d, nofireauth.CleanLine(err.Error()))
	}
}
