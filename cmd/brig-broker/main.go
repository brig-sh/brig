// Command brig-broker is the credential broker of brokered routes, one per
// host. brig starts it on the first run that needs a route, and stops it when
// the last sandbox it serves is stopped or removed.
//
// It serves internal/broker on a loopback port, the one recorded in its
// directory, and takes its orders from
// brig over a unix socket in its directory: add a sandbox's routes, mint a
// session token, remove a sandbox, report, stop. It reads the credentials a
// route injects from brig's secret store, and refreshes the ones with a
// lifecycle through internal/renew. That refresher is why this is a binary of
// its own: no package on brig's run path links it.
//
// On a Kubernetes node there is no keychain and no Secret Service, and a pod
// reaches the broker over the network. With --secret-dir the credentials are
// the files of a mounted Secret, one file per secret, and the store is
// read-only: a refreshed credential stays in memory and is logged once as not
// written back. With --listen the routes are served on a TCP address with TLS
// in place of the loopback port, and a request is bound to the sandbox
// registered with the address it came from. docs/broker.md ("Running the
// broker on a node") describes both.
//
// Nothing it holds goes on a command line. The host key that signs the tokens
// is a file in its directory that only it reads. docs/broker.md describes it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/secret"

	// The gcp-secret-manager store that BRIG_SECRET_STORE can name, which
	// registers itself with secret.Open. brig starts the broker with the
	// settings that select the store (injector.BrokerEnvNames), and without
	// this import a broker on a host that chose that store would refuse to
	// open one.
	_ "github.com/brig-sh/brig/internal/secret/remote/gcpsm"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, serverConfig{openStore: secret.Open}))
}

// run parses the command line and serves cfg on the directory it names until
// stopped. It returns the exit status. cfg carries everything but the
// directory: main passes brig's secret store, and the tests a memory store
// and an upstream of their own.
func run(args []string, stdout, stderr io.Writer, cfg serverConfig) int {
	fs := flag.NewFlagSet("brig-broker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	version := fs.Bool("version", false, "print build version and exit")
	dir := fs.String("dir", "", "the broker directory, ~/.brig/host/broker (required)")
	listen := fs.String("listen", "", "serve the routes on this host:port with TLS instead of on a loopback port; "+
		"the port file is neither read nor written")
	secretDir := fs.String("secret-dir", "", "read credentials from the files of this directory, one per secret, "+
		"instead of brig's secret store; the directory is read-only")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *version && fs.NArg() == 0 {
		// Inspecting an installed build must not start a broker.
		_, _ = fmt.Fprintf(stdout, "brig-broker %s\n", buildinfo.Read())
		return 0
	}
	if *dir == "" || fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "usage: brig-broker --version | --dir <dir> [--listen <host:port>] [--secret-dir <dir>]; brig starts it, there is no need to run it by hand")
		return 2
	}
	// Every file the broker creates is its own: the host key, the CA key,
	// the audit log and the control socket.
	syscall.Umask(0o077)
	cfg.dir = *dir
	cfg.secretDir = *secretDir
	cfg.listen = *listen
	srv, err := newServer(cfg)
	if err == errAlreadyRunning {
		_, _ = fmt.Fprintln(stderr, "brig-broker: another broker is serving", *dir)
		return 0
	}
	var held *portHeldError
	if errors.As(err, &held) {
		// brig reads this line from the log and refuses the run.
		_, _ = fmt.Fprintln(stderr, "brig-broker:", err)
		return 3
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "brig-broker:", err)
		return 1
	}
	// What goes to stderr, a panic included, follows the broker log when
	// it rotates.
	if srv.log != nil {
		srv.log.reopened = followStderr
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	// The broker has its own session, and a hangup of the terminal brig ran
	// in is not a reason to drop every route on the host.
	signal.Ignore(syscall.SIGHUP)
	if err := srv.serve(ctx); err != nil {
		_, _ = fmt.Fprintln(stderr, "brig-broker:", err)
		return 1
	}
	return 0
}
