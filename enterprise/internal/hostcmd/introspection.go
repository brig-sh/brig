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
		token, unaccepted, timedOut, expired := recordings.LeaseToken(d)
		switch {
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
			_, err := fmt.Fprintf(out, "The warden on this host no longer reports to %s, and its key is revoked. The bundle stays installed.\n", d)
			return err
		}
		lease, err := ls.Verified(rec, now())
		if err != nil {
			return fmt.Errorf("this host holds no lease that verifies for %s; a brig run fetches one: %s", d, clean(err.Error()))
		}
		res, err := introspection.Enable(ctx, deps, rec, lease, token)
		if err != nil {
			return errors.New(clean(err.Error()))
		}
		if res.Installed {
			fmt.Fprintf(out, "Installed the introspection bundle %s (%s).\n", clean(res.Version), res.Digest)
			if res.Backup != "" {
				fmt.Fprintf(out, "The tree it replaced is backed up in %s.\n", res.Backup)
			}
		} else {
			fmt.Fprintf(out, "The introspection bundle %s is already installed.\n", clean(res.Version))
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
	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"apiVersion": "brig.sh/v1alpha1", "kind": "HostIntrospection", "data": f})
	}
	kinds := none
	if len(f.Kinds) > 0 {
		kinds = strings.Join(f.Kinds, ", ")
	}
	_, err := fmt.Fprintf(out, "deployment: %s\nconsent:    %s\ngranted:    %t\ninstalled:  %s\ndigest:     %s\nexpires:    %s\nreports:    %s\n",
		f.Deployment, f.Consent, f.Granted, f.Installed, f.Digest, f.Expires, kinds)
	return err
}

func introspectionDeps(stateDir string) (introspection.Deps, error) {
	agentDir, err := introspection.DefaultAgentDir()
	if err != nil {
		return introspection.Deps{}, err
	}
	api := nofireauth.NewHTTPClient(introspection.DefaultDescriptorTimeout)
	return introspection.Deps{
		HTTP: api, Puller: introspection.ORASPuller{}, Verifier: introspection.CosignVerifier{},
		Installer:     introspection.ScriptInstaller{},
		Backup:        introspection.TarBackup(filepath.Join(stateDir, "host", "backups"), stateDir, now),
		RestartWarden: introspection.SystemdRestart,
		StateDir:      stateDir, AgentDir: agentDir,
		BrokerAudit: []string{filepath.Join(stateDir, "host", "broker", "audit.log")},
		Platform:    runtime.GOOS + "/" + runtime.GOARCH, Version: "brig", Now: now,
	}, nil
}
