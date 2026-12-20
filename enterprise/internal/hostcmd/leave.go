// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
)

// stopLeaving is the reason of the stop marker brig host leave writes. The
// marker stands after a leave when the record could not be deleted, and then
// brig host status shows it, and when an agent was still stopping, which
// exits on it.
const stopLeaving = "brig host leave"

// leaveCmd is brig host leave [URL] [--unreadable]. It deletes a managed
// host's record and what this host keeps beside it, and sends nothing: the
// deployment still accepts the host key until an administrator revokes the
// host. A server has nobody to answer a prompt, so every keyring call is
// bounded, and a run after a failed one finishes the job.
func leaveCmd(out io.Writer, args []string) error {
	var unreadable bool
	arg, help, err := parse("leave", args, func(fs *flag.FlagSet) { fs.BoolVar(&unreadable, "unreadable", false, "") })
	if err != nil {
		return err
	}
	if help {
		_, err := io.WriteString(out, hostUsage)
		return err
	}
	d, _, err := nofireauth.ResolveDeployment(arg, getenv(nofireauth.EnvURL))
	if err != nil {
		return errors.New(clean(err.Error()))
	}
	store, err := openStore()
	if err != nil {
		return fmt.Errorf("brig host leave needs the keyring that keeps the host record: %s", clean(err.Error()))
	}
	account := hostlease.RecordAccount(d.String())
	rctx, cancel := context.WithTimeout(context.Background(), probeWait)
	defer cancel()
	rec, loadErr := waitKeyring(rctx, func() (hostlease.HostRecord, error) { return store.Load(d.String()) })
	found := true
	switch err := loadErr; {
	case errors.Is(err, context.DeadlineExceeded):
		return errKeyringWait("brig host leave", "Brig changed nothing")
	case errors.Is(err, hostlease.ErrNotFound):
		found = false
	case hostlease.StoreFailed(err):
		// The store did not answer, such as a remote store that is down. The
		// record may be there and intact, so it is no unreadable record to
		// delete, even with --unreadable: the person who gave it was told
		// the record could not be read, not that the store could not be.
		return fmt.Errorf("cannot read the host record for %s from brig's secret store: %s. The record may be there and intact, so brig host leave changed nothing. Run brig host leave %s again once the store answers", d, clean(err.Error()), d)
	case err != nil && !unreadable:
		// A record that cannot be read may be a laptop's, which holds the
		// policy its runs obey, so it goes only when the person says so.
		return fmt.Errorf("cannot read the host record for %s, so brig host leave kept it: %s. It may be a laptop's or a managed host's; its keychain item is \"brig host\" with the account %s. To delete it anyway, run brig host leave %s --unreadable", d, clean(err.Error()), account, d)
	case err != nil:
	case unreadable:
		return fmt.Errorf("the host record for %s can be read, so --unreadable is not needed and brig host leave changed nothing. Run brig host leave %s without it", d, d)
	case !rec.Managed && rec.Revoked && rec.ConnectorID == "":
		return revokedMarker(d, "brig host leave kept it", "")
	case !rec.Managed:
		return fmt.Errorf("this host is enrolled with %s by brig login, and its record holds the policy its runs must obey, so brig host leave kept it. brig logout %s removes it", d, d)
	}

	ls, lerr := openLeases()
	dir, forgetLeases := "", func(string) error { return lerr }
	if lerr == nil {
		dir, forgetLeases = filepath.Dir(ls.Dir()), ls.Forget
	}
	if !found {
		// A logout, or a leave whose delete failed and that a person
		// finished by hand, can leave the leases and the marker behind. An
		// agent the first run told to stop may still hold the lock: then the
		// marker stays, since the agent may stop on it.
		fmt.Fprintf(out, "This host is not enrolled with %s, so there is no host record to delete.\n", d)
		f := hostlease.Forgotten{LeasesErr: forgetLeases(d.String())}
		if dir != "" {
			if _, marked := hostlease.ReadStopMarker(dir, d.String()); marked {
				f.Stopping = !hostlease.WaitForUnlock(dir, d.String(), probeLockWait)
			}
		}
		return finishLeave(out, d, dir, f)
	}
	if loadErr == nil {
		fmt.Fprintf(out, "Host %s, connector %s, leaves %s.\n", clean(rec.Host), clean(rec.ConnectorID), d)
	} else {
		fmt.Fprintf(out, "Deleting the unreadable host record for %s, the keychain item with the account %s.\n", d, account)
	}
	// Before anything is deleted: a step that fails ends the command early,
	// and once the record is gone no later run knows the connector.
	who := "the host"
	if loadErr == nil && rec.ConnectorID != "" {
		who = "connector " + clean(rec.ConnectorID)
	}
	fmt.Fprintf(out, "Brig sends nothing to %s. Until an administrator revokes %s in the Control Room, the Control Room still accepts the host key in this record.\n", d, who)
	timedOut := false
	f := hostlease.Forget(dir, d.String(), stopLeaving, forgetLeases, func() error {
		dctx, cancel := context.WithTimeout(context.Background(), probeWait)
		defer cancel()
		_, err := waitKeyring(dctx, func() (struct{}, error) { return struct{}{}, store.Delete(d.String()) })
		timedOut = errors.Is(err, context.DeadlineExceeded)
		return err
	})
	switch {
	case timedOut:
		reportForget(out, d, f)
		return errKeyringWait("brig host leave", leaveDone(dir, f)+", but the host record may still be kept")
	case f.RecordErr != nil:
		reportForget(out, d, f)
		return fmt.Errorf("cannot delete the host record for %s: %s. %s; the record is still kept, as the keychain item \"brig host\" with the account %s. Run brig host leave %s again", d, clean(f.RecordErr.Error()), leaveDone(dir, f), account, d)
	}
	if err := finishLeave(out, d, dir, f); err != nil {
		return err
	}
	fmt.Fprintf(out, "Deleted the host record and the stored leases for %s.\n", d)
	fmt.Fprintln(out, "Sandboxes running on this host were left running.")
	return nil
}

// finishLeave reports what Forget left undone and, once no agent holds the
// lock and the record is gone, removes the stop marker: with no record no
// agent starts, and the marker would only be a file for a host that is not
// enrolled. A lease that could not be deleted fails the command.
func finishLeave(out io.Writer, d nofireauth.Deployment, dir string, f hostlease.Forgotten) error {
	reportForget(out, d, f)
	if dir != "" && f.MarkerErr == nil && !f.Stopping {
		if err := hostlease.RemoveStopMarker(dir, d.String()); err != nil {
			fmt.Fprintf(out, "Could not remove the reporting stop marker for %s: %s\n", d, clean(err.Error()))
		}
	}
	if f.LeasesErr != nil {
		return fmt.Errorf("the stored leases for %s are still kept. Delete the files of its deployment from the host directory of brig's state directory, or run brig host leave %s again", d, d)
	}
	return nil
}

// probeLockWait is how long a leave with no record waits for the agent's lock.
// It is longer than another command's own look at the lock, which takes it for
// a moment, and not a wait for an agent to stop.
const probeLockWait = 500 * time.Millisecond

// leaveDone says what Forget did before the record delete failed. With no
// state directory dir, Forget told no agent to stop.
func leaveDone(dir string, f hostlease.Forgotten) string {
	stopped, leases := "stopped the reporting agent", "deleted the stored leases"
	switch {
	case dir == "":
		stopped = "could not tell the reporting agent to stop"
	case f.MarkerErr != nil:
		stopped = "could not write the reporting stop marker"
	case f.Stopping:
		stopped = "told the reporting agent to stop"
	}
	if f.LeasesErr != nil {
		leases = "could not delete the stored leases"
	}
	return "Brig " + stopped + " and " + leases
}

// reportForget says how stopping the agent and deleting the leases went.
func reportForget(out io.Writer, d nofireauth.Deployment, f hostlease.Forgotten) {
	switch {
	case f.MarkerErr != nil:
		fmt.Fprintf(out, "Could not write the reporting stop marker for %s: %s\n", d, clean(f.MarkerErr.Error()))
	case f.Stopping:
		fmt.Fprintf(out, "The reporting agent for %s is still stopping; it will exit shortly.\n", d)
	}
	if f.LeasesErr != nil {
		fmt.Fprintf(out, "Cannot delete the stored leases for %s: %s\n", d, clean(f.LeasesErr.Error()))
	}
}
