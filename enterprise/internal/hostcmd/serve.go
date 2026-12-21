// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"errors"
	"io"

	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/cli"
)

// exitNoRestart is EX_CONFIG from sysexits.h. A systemd unit names it in
// RestartPreventExitStatus, so an agent that a restart cannot fix is not
// restarted over and over.
const exitNoRestart = 78

// serve is the agent brig host serve runs; the tests replace it.
var serve = hostagent.Serve

// serveCmd is brig host serve URL. It runs in the foreground until a signal
// or a failure, and never detaches: systemd runs it.
func serveCmd(out io.Writer, args []string) error {
	arg, help, err := parse("serve", args, nil)
	if err != nil {
		return err
	}
	if help {
		_, err := io.WriteString(out, hostUsage)
		return err
	}
	if arg == "" {
		return cli.Usagef("usage: brig host serve URL")
	}
	d, err := nofireauth.ParseDeployment(arg)
	if err != nil {
		return errors.New(clean(err.Error()))
	}
	return serveExit(serve(out, d.String()))
}

// serveExit gives an error the agent says a restart cannot fix exit status 78.
func serveExit(err error) error {
	if err == nil {
		return nil
	}
	msg := errors.New("brig host serve stopped: " + clean(err.Error()))
	if errors.Is(err, hostagent.ErrNoRestart) {
		return &cli.StatusError{Code: exitNoRestart, Err: msg}
	}
	return msg
}
