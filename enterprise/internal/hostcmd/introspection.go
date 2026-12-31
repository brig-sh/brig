// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/introspection"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/recordings"
)

// IntrospectionFields are what brig host introspection status shows.
type IntrospectionFields struct {
	Deployment string   `json:"deployment"`
	Consent    string   `json:"consent"`
	Granted    bool     `json:"granted"`
	Installed  string   `json:"installed"`
	Digest     string   `json:"digest"`
	Expires    string   `json:"expires"`
	Kinds      []string `json:"kinds"`
	// Runtime is, on a Mac with the package installed for the deployment,
	// the hull its runs boot on, introspected. RuntimeProblem says why runs
	// are not introspected when the package is recorded but not all there.
	// Both are empty on Linux.
	Runtime        string `json:"runtime,omitempty"`
	RuntimeProblem string `json:"runtimeProblem,omitempty"`
}

// introspectionCmd is brig host introspection status|enable|disable [URL].
func introspectionCmd(out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: brig host introspection status|enable|disable [URL]")
	}
	sub, rest := args[0], args[1:]
	var asJSON bool
	arg, help, err := parse("introspection "+sub, rest, func(fs *flag.FlagSet) {
		if sub == "status" {
			fs.BoolVar(&asJSON, "json", false, "")
		}
	})
	if err != nil || help {
		return err
	}
	d, rec, found, err := load(arg)
	if err != nil {
		return err
	}
	if !found {
		_, err := fmt.Fprintf(out, "This host is not enrolled with %s. brig login enrolls it.\n", d)
		return err
	}
	if err := laptopOnly(d, rec, "host introspection"); err != nil {
		return err
	}
	ls, err := openLeases()
	if err != nil {
		return fmt.Errorf("cannot open the lease store: %s", clean(err.Error()))
	}
	stateDir := filepath.Dir(ls.Dir())
	switch sub {
	case "status":
		return introspectionStatus(out, d, rec, ls, stateDir, asJSON)
	case "enable", "disable":
		deps, err := introspectionDeps(stateDir)
		if err != nil {
			return err
		}
		ctx := context.Background()
		store, err := openStore()
		if err != nil {
			return fmt.Errorf("brig host needs a keychain to keep the host record: %s", clean(err.Error()))
		}
		deps.SaveRecord = store.Save
		// The token is read through the recordings glue, the one package that
		// reads it, under the rules a lease request follows: no token for a
		// trust store the sign-in did not accept, and a bounded keychain wait.
		token, unaccepted, timedOut, expired, terr := recordings.LeaseToken(d)
		switch {
		case terr != nil:
			// brig login reads and writes the same store, so it is not the fix.
			return fmt.Errorf("the sign-in for %s could not be read from brig's secret store: %s", d, clean(terr.Error()))
		case unaccepted != "":
			return fmt.Errorf("%s is set and was not accepted when you signed in. Run brig login %s to accept it", unaccepted, d)
		case timedOut:
			return errors.New("the keychain did not answer in time, so the sign-in could not be read")
		case expired || token == "":
			return fmt.Errorf("the sign-in for %s has expired or is missing; run brig login %s", d, d)
		}
		if sub == "disable" {
			if err := introspection.Disable(ctx, deps, rec, token); err != nil {
				return errors.New(clean(err.Error()))
			}
			restartAgent(out, stateDir, d.String())
			if _, err := fmt.Fprintf(out, "The warden on this host no longer reports to %s, and its key is revoked. The bundle stays installed.\n", d); err != nil {
				return err
			}
			if prefix, ok := macPrefix(); ok {
				_, err := fmt.Fprintf(out, "Runs for %s boot on the stock runtime again. %s/share/install-macos.sh --uninstall --prefix %s removes the package.\n",
					d, prefix, prefix)
				return err
			}
			return nil
		}
		lease, err := ls.Verified(rec, now())
		if err != nil {
			return fmt.Errorf("this host holds no lease that verifies for %s; a brig run fetches one: %s", d, clean(err.Error()))
		}
		res, err := introspection.Enable(ctx, deps, rec, lease, token)
		if err != nil {
			return errors.New(clean(err.Error()))
		}
		restartAgent(out, stateDir, d.String())
		if res.Installed {
			fmt.Fprintf(out, "Installed the introspection bundle %s (%s).\n", clean(res.Version), res.Digest)
			if res.Backup != "" {
				fmt.Fprintf(out, "The tree it replaced is backed up in %s.\n", res.Backup)
			}
		} else {
			fmt.Fprintf(out, "The introspection bundle %s is already installed.\n", clean(res.Version))
		}
		if prefix, ok := macPrefix(); ok {
			fmt.Fprintf(out, "Runs for %s are introspected: they boot on %s/libexec/hull.\n", d, prefix)
		}
		_, err = fmt.Fprintf(out, "The warden reports %s to %s.\n", strings.Join(res.Kinds, ", "), d)
		return err
	}
	return fmt.Errorf("brig host introspection has no %q command; it has status, enable and disable", clean(sub))
}

func introspectionStatus(out io.Writer, d nofireauth.Deployment, rec hostlease.HostRecord, ls *hostlease.LeaseStore, stateDir string, asJSON bool) error {
	f := IntrospectionFields{Deployment: d.String(), Consent: none, Installed: none, Digest: none, Expires: none}
	if rec.Contain != "" {
		f.Consent = rec.Contain
	}
	if l, err := ls.Verified(rec, now()); err == nil && !l.Expired(now()) {
		f.Granted = l.Grants(hostlease.CapabilityIntrospect)
	}
	if desc, ok := introspection.Installed(rec, stateDir, now()); ok {
		f.Installed, f.Digest = clean(desc.Bundle.Version), desc.Bundle.Ref
		f.Expires = desc.ExpiresAt.Format(time.RFC3339)
		f.Kinds = slices.Clone(desc.Kinds)
	}
	if rr, ok := introspection.ReadRuntimeRecord(stateDir); ok && rr.Deployment == d.String() {
		if err := introspection.CheckPackage(rr.Prefix); err != nil {
			// Not clean, which cuts a long line: the error names paths of
			// the record, which checkMacPrefix keeps to graphic characters.
			f.RuntimeProblem = err.Error()
		} else {
			f.Runtime = filepath.Join(rr.Prefix, "libexec", "hull")
		}
	}
	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"apiVersion": "brig.sh/v1alpha1", "kind": "HostIntrospection", "data": f})
	}
	kinds := none
	if len(f.Kinds) > 0 {
		kinds = strings.Join(f.Kinds, ", ")
	}
	_, err := fmt.Fprintf(out, "deployment: %s\nconsent:    %s\ngranted:    %t\ninstalled:  %s\ndigest:     %s\nexpires:    %s\nreports:    %s\n",
		f.Deployment, f.Consent, f.Granted, f.Installed, f.Digest, f.Expires, kinds)
	if err != nil {
		return err
	}
	switch {
	case f.Runtime != "":
		_, err = fmt.Fprintf(out, "runtime:    %s (runs are introspected)\n", f.Runtime)
	case f.RuntimeProblem != "":
		_, err = fmt.Fprintf(out, "runtime:    stock (runs are not introspected: %s)\n", f.RuntimeProblem)
	}
	return err
}

// StartAgent starts the reporting agent of a deployment, as a run does. The
// brig command sets it.
var StartAgent func(deployment string)

// agentRestartWait is how long enable and disable, and brig host enroll, wait
// for a running reporting agent to stop, as brig logout waits.
var agentRestartWait = 5 * time.Second

// restartAgent ends the reporting agent running for deployment, if one is,
// and starts it again. An agent reads the host record and its own binary when
// it starts. One left running would keep leaving broker refusals to a warden
// that disable revoked, or send them beside the warden that enable started,
// and after an upgrade it would run the brig it started from. With no agent
// running there is nothing to restart: the next run starts one.
func restartAgent(out io.Writer, stateDir, deployment string) {
	if !hostlease.LockHeld(stateDir, deployment) {
		return
	}
	if err := hostlease.WriteStopMarker(stateDir, deployment, hostlease.StopIntrospectionChanged, now()); err != nil {
		fmt.Fprintf(out, "Could not restart the reporting agent: %s. It picks up the change when it next starts.\n", clean(err.Error()))
		return
	}
	hostlease.WaitForUnlock(stateDir, deployment, agentRestartWait)
	if err := hostlease.RemoveStopMarker(stateDir, deployment); err != nil {
		fmt.Fprintf(out, "Could not clear the reporting stop marker for %s: %s. brig login clears it.\n", deployment, clean(err.Error()))
		return
	}
	if StartAgent != nil {
		StartAgent(deployment)
	}
}

// macPrefix is where the macOS package is installed, on macOS only.
func macPrefix() (string, bool) {
	if runtime.GOOS != "darwin" {
		return "", false
	}
	p, err := introspection.DefaultMacPrefix()
	return p, err == nil
}

func introspectionDeps(stateDir string) (introspection.Deps, error) {
	return introspectionDepsFor(runtime.GOOS, runtime.GOARCH, stateDir)
}

// introspectionDepsFor is introspectionDeps for goos/goarch, so a test on
// either OS sees what the other gets.
func introspectionDepsFor(goos, goarch, stateDir string) (introspection.Deps, error) {
	api := nofireauth.NewHTTPClient(introspection.DefaultDescriptorTimeout)
	backups := filepath.Join(stateDir, "host", "backups")
	audit := filepath.Join(stateDir, "host", "broker", "audit.log")
	deps := introspection.Deps{
		HTTP: api, Puller: introspection.ORASPuller{}, Verifier: introspection.CosignVerifier{},
		StateDir: stateDir,
		Platform: goos + "/" + goarch, Version: "brig", Now: now,
	}
	if goos == "darwin" {
		prefix, err := introspection.DefaultMacPrefix()
		if err != nil {
			return introspection.Deps{}, err
		}
		deps.Installer = introspection.MacInstaller{Prefix: prefix}
		deps.Backup = introspection.MacTarBackup(backups, stateDir, prefix, now)
		deps.RestartWarden = introspection.LaunchdRestart{Prefix: prefix}.Restart
		deps.AgentDir = introspection.MacAgentDir(prefix)
		deps.InstalledOnDisk = introspection.MacPackageInstalled(prefix)
		deps.RuntimePrefix = prefix
		deps.BrokerAudit = []string{audit}
		return deps, nil
	}
	agentDir, err := introspection.DefaultAgentDir()
	if err != nil {
		return introspection.Deps{}, err
	}
	deps.Installer = introspection.ScriptInstaller{}
	deps.Backup = introspection.TarBackup(backups, stateDir, now)
	deps.RestartWarden = introspection.SystemdRestart
	deps.AgentDir = agentDir
	deps.BrokerAudit = []string{audit}
	return deps, nil
}
