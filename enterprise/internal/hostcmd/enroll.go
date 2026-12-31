// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/login"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/tpmkey"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/wrap"
)

// The seams of brig host enroll that the tests replace.
var (
	// stdin is where --token-file - reads, and stdinIsTerminal says whether
	// it is a terminal.
	stdin           io.Reader = os.Stdin
	stdinIsTerminal           = func() bool { return wrap.IsTerminal(os.Stdin) }
	// enrollDeps is what the enrollment reads from the host, as brig login
	// reads it.
	enrollDeps = func() hostlease.Deps {
		return hostlease.Deps{Hostname: hostlease.HostName, Version: buildinfo.Read().Version}
	}
	// probeWait bounds the keyring before the request: the read of an earlier
	// record and the write that proves it can keep a new one.
	probeWait = 30 * time.Second
	// euid is the user a token file must belong to. A test cannot chown a
	// file, so it changes this instead.
	euid = os.Geteuid
	// hostTPM is the TPM that holds the ECDSA half of a managed host's key,
	// nil off Linux. Tests put a fake here, so none opens /dev/tpmrm0.
	hostTPM = hostlease.SystemTPM()
)

// maxTokenFile bounds the read of a token. A token is 49 bytes.
const maxTokenFile = 4 << 10

// enrollCmd is brig host enroll <deployment URL> --token-file PATH
// [--trust-env] [--require-tpm | --software-key]. A server has no person
// signed in, so an administrator mints a one-time token in the Control Room
// and the server enrolls with it. Each step that can fail without the
// network fails before the request, so a token is spent only on a request
// that can be kept. The host's key is made in the TPM when one is usable,
// so a copy of the record cannot sign as the host.
func enrollCmd(out io.Writer, args []string) error {
	var tokenFile string
	var trustEnv, requireTPM, softwareKey bool
	arg, help, err := parse("enroll", args, func(fs *flag.FlagSet) {
		fs.StringVar(&tokenFile, "token-file", "", "")
		fs.BoolVar(&trustEnv, "trust-env", false, "")
		fs.BoolVar(&requireTPM, "require-tpm", false, "")
		fs.BoolVar(&softwareKey, "software-key", false, "")
	})
	if err != nil {
		return err
	}
	if help {
		_, err := io.WriteString(out, hostUsage)
		return err
	}
	if arg == "" || tokenFile == "" {
		return cli.Usagef("usage: brig host enroll URL --token-file PATH [--trust-env] [--require-tpm | --software-key]")
	}
	if requireTPM && softwareKey {
		return cli.Usagef("brig host enroll: --require-tpm and --software-key cannot be given together")
	}
	keyChoice := hostlease.KeyTPMIfAny
	switch {
	case requireTPM:
		keyChoice = hostlease.KeyRequireTPM
	case softwareKey:
		keyChoice = hostlease.KeySoftware
	}
	if err := hostlease.CheckHostNameEnv(); err != nil {
		return err
	}
	d, err := nofireauth.ParseDeployment(arg)
	if err != nil {
		return errors.New(clean(err.Error()))
	}
	trust, err := enrollTrust(trustEnv)
	if err != nil {
		return err
	}
	token, err := readToken(tokenFile)
	if err != nil {
		return err
	}
	if err := hostlease.CheckEnrollmentToken(token); err != nil {
		return err
	}
	// The record has no other home than brig's secret store. By default that
	// is the operating system's keyring, and a headless server often has none:
	// no D-Bus session bus, so no Secret Service on Linux. A store that
	// BRIG_SECRET_STORE chose says what is wrong with it. Either refusal comes
	// before the token is spent.
	store, err := openStore()
	if err != nil && !errors.Is(err, hostlease.ErrNoKeychain) {
		return fmt.Errorf("Brig could not open the secret store that keeps the host record, so it sent nothing and the token is not spent: %s", clean(err.Error()))
	}
	if err != nil {
		return fmt.Errorf("with no other secret store chosen, brig host enroll keeps the managed host record in the operating system's keyring: the login keychain on macOS, or on Linux a Secret Service keyring (gnome-keyring or KWallet) on the D-Bus session bus. Brig could not open one, so it sent nothing and the token is not spent: %s", clean(err.Error()))
	}
	// The read and the test write below share one bound: on a locked keyring
	// either can wait on an unlock prompt nobody sees.
	kctx, cancel := context.WithTimeout(context.Background(), probeWait)
	defer cancel()
	old, err := waitKeyring(kctx, func() (hostlease.HostRecord, error) { return store.Load(d.String()) })
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errKeyringWait("brig host enroll", "Brig sent nothing and the token is not spent")
	case errors.Is(err, hostlease.ErrNotFound):
	case err != nil:
		return fmt.Errorf("cannot read the host record for %s, so Brig sent nothing: %s", d, clean(err.Error()))
	case !old.Managed:
		return laptopKept(d, old.Revoked && old.ConnectorID == "", false)
	}

	// The first write of the record comes after the Control Room took the
	// token, and the read above does not show a keyring that cannot be
	// written: on a locked collection a missing record reads as not found,
	// with no prompt. So a write is proved first.
	_, err = waitKeyring(kctx, func() (struct{}, error) { return struct{}{}, store.Probe() })
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errKeyringWait("brig host enroll", "Brig sent nothing and the token is not spent")
	case err != nil:
		return fmt.Errorf("Brig cannot write to the secret store that keeps the host record, so it sent nothing and the token is not spent: %s", clean(err.Error()))
	}

	login.PrintProxy(out, d)
	deps := enrollDeps()
	deps.TPM, deps.Key = hostTPM, keyChoice
	rec, err := hostlease.EnrollManaged(context.Background(), deps, d, token)
	switch {
	case errors.Is(err, hostlease.ErrRevoked):
		// As brig login does: a managed record that stands is marked, so
		// status shows the revocation. With none, no marker is made: it would
		// change what a run does on a host with no record.
		if old.Managed {
			if merr := hostlease.MarkRevoked(store, d.String(), now()); merr != nil {
				fmt.Fprintf(out, "Cannot record the revocation for %s: %s\n", d, clean(merr.Error()))
			}
		}
		return fmt.Errorf("%s revoked this host, so it was not enrolled. Ask an administrator of %s to restore it", d, d)
	case errors.Is(err, hostlease.ErrContained):
		return fmt.Errorf("%s contained this host, so it was not enrolled. An administrator of %s can release it; then run brig host enroll again", d, d)
	case errors.Is(err, hostlease.ErrKeyOff):
		return fmt.Errorf("%s turned this host's key off, so it was not enrolled. An owner or an administrator of %s can reinstate it; then run brig host enroll again", d, d)
	case errors.Is(err, hostlease.ErrTPMFailed):
		return fmt.Errorf("%s. Brig sent nothing and the token is not spent. To enroll with a key in software instead, run brig host enroll again with --software-key", clean(err.Error()))
	case errors.Is(err, tpmkey.ErrUnavailable):
		// Only --require-tpm turns a missing TPM into a refusal.
		return fmt.Errorf("--require-tpm is set, and Brig cannot use a TPM here (%s), so it sent nothing and the token is not spent.%s", clean(err.Error()), tpmAccess(err, ""))
	case err != nil:
		return errors.New(nofireauth.CleanMessage(err.Error()))
	}
	if len(trust) > 0 {
		rec.Trust = trust
	}
	if err := store.Save(rec); err != nil {
		// brig login saved a record since the check above. A managed record
		// is never refused here: it is of the kind this saves.
		var kerr *hostlease.KindError
		if errors.As(err, &kerr) && !kerr.Managed {
			return laptopKept(d, kerr.Marker, true)
		}
		if errors.Is(err, hostlease.ErrSigningKeyChanged) {
			return fmt.Errorf("%s enrolled this host, but its signing key is not the one the host record pinned, so Brig kept the record as it was. The token is spent. To trust the new key, run brig host leave %s, then enroll again with a new token", d, d)
		}
		return fmt.Errorf("%s enrolled this host, but Brig could not keep the host record: %s. The token is spent; ask an administrator for a new one, then run brig host enroll again", d, clean(err.Error()))
	}
	// A fresh enrollment clears what an earlier one left, as brig login does:
	// the stop marker that brig logout or a refusal wrote would show the new
	// host as stopped, and the announced state would hide the reporting notice.
	// The kept managed lease goes too: it names the connector and the machine,
	// not the enrollment, so it would still verify, and brig host serve would
	// report under it before it asked for one of the new enrollment. An agent
	// still running holds the old record and that lease in memory and could
	// write the lease back, so it is stopped first.
	if ls, err := openLeases(); err == nil {
		dir := filepath.Dir(ls.Dir())
		forgetManagedLease(out, ls, dir, d)
		_ = hostlease.RemoveAnnounced(dir, d.String())
	}
	row := func(label, v string) { fmt.Fprintf(out, "%-14s %s\n", label+":", v) }
	fmt.Fprintf(out, "Host %s is enrolled with %s as a managed host.\n", clean(rec.Host), d)
	row("Connector", clean(rec.ConnectorID))
	row("Team", orNone(clean(rec.Team)))
	row("Environment", orNone(clean(rec.Environment)))
	row("Signing key", clean(rec.SigningKeyID)+" (pinned)")
	row("Key location", keyLocation(rec))
	row("Key custody", clean(rec.ReportingCustody))
	row("Containment", "accepted, as a managed host's enrollment requires")
	if rec.NoTPM != nil {
		fmt.Fprintf(out, "The host's signing key is in software, in the host record, because Brig cannot use a TPM here (%s). A copy of the record can sign as this host.%s\n",
			clean(rec.NoTPM.Error()), tpmAccess(rec.NoTPM, " then run brig host enroll again with a new token"))
	}
	// Everything the Control Room may do to this host is named here: this is
	// what the operator reads to know what the enrollment allows.
	fmt.Fprintf(out, "The Control Room may now stop sandboxes on this host, remove them, which deletes each sandbox and the guest home Brig made for it, and revoke their credentials. It may also create a sandbox on it, which boots under the deployment's sandbox policy. It may run a command in a sandbox it created, with the environment values the command carries. A sandbox it creates gets the credentials its profile names, from the secret store of the user the agent runs as and from the environment of its service. The Control Room picks the profile, so it chooses which of those credentials reach a sandbox it creates.\nbrig host serve %s runs this host's agent.\n", d)
	return nil
}

// forgetManagedLease deletes the kept managed lease for d while a stop marker
// stands, and clears the marker last: while it stands, the agent systemd starts
// next exits before it reads the lease. It clears the marker however it
// returns, and holds back a signal that would end Brig meanwhile, for at most
// about agentRestartWait. A marker left behind would make each start of brig
// host serve exit 1, and systemd would start it again without end. A signal
// inherited as ignored stays ignored.
func forgetManagedLease(out io.Writer, ls *hostlease.LeaseStore, dir string, d nofireauth.Deployment) {
	held := make(chan os.Signal, 1)
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			signal.Notify(held, sig)
		}
	}
	defer signal.Stop(held)
	defer func() {
		if err := hostlease.RemoveStopMarker(dir, d.String()); err != nil {
			fmt.Fprintf(out, "Could not clear the reporting stop marker for %s: %s. brig host serve exits while that file is there, so delete it.\n", d, clean(err.Error()))
		}
	}()
	stopRunningServe(out, dir, d)
	if err := ls.ForgetManaged(d.String()); err != nil {
		fmt.Fprintf(out, "Could not delete the kept managed lease for %s: %s\n", d, clean(err.Error()))
	}
}

// stopRunningServe ends a brig host serve for d that is running, if one is, as
// brig login ends a laptop's agent: it writes the stop marker, waits briefly
// for the agent's lock, and leaves the marker for its caller to clear. The
// marker's reason is not brig login's: brig host serve exits 78 on that one,
// and a unit with RestartPreventExitStatus=78 would then leave the new record
// with no agent. It writes the marker with no agent running too: one that
// starts before the kept lease is deleted could load that lease, and would hold
// it until its half life. With none running the wait ends at once.
func stopRunningServe(out io.Writer, dir string, d nofireauth.Deployment) {
	if err := hostlease.WriteStopMarker(dir, d.String(), hostlease.StopManagedEnrolledAgain, now()); err != nil {
		fmt.Fprintf(out, "Could not write the stop marker that ends a running brig host serve for %s: %s. If one runs, restart it so that it uses the new enrollment.\n", d, clean(err.Error()))
		return
	}
	if !hostlease.WaitForUnlock(dir, d.String(), agentRestartWait) {
		fmt.Fprintf(out, "The running brig host serve for %s has not stopped yet. Restart it so that it uses the new enrollment.\n", d)
	}
}

// keyLocation says where the host's own signing key is.
func keyLocation(rec hostlease.HostRecord) string {
	if rec.KeyInTPM() {
		return "TPM (the ECDSA half; the ML-DSA half is in the host record)"
	}
	return "software, in the host record"
}

// tpmAccess is what to do when err says Brig may not open the TPM device, or
// "" for another cause. then is what to run after, if anything.
func tpmAccess(err error, then string) string {
	if !errors.Is(err, fs.ErrPermission) {
		return ""
	}
	if then != "" {
		then = ";" + then
	}
	return " To use the TPM, give the user Brig runs as read and write access to /dev/tpmrm0, usually by adding it to the tss group" + then + "."
}

// laptopKept is the refusal to replace a record brig login made: marker says
// it is the revocation marker brig login leaves with no record behind it, and
// spent says the deployment enrolled the host before the save found it.
func laptopKept(d nofireauth.Deployment, marker, spent bool) error {
	what, tail := "did not replace it and sent nothing", ""
	switch {
	case spent:
		what, tail = "did not replace it", fmt.Sprintf(". %s enrolled this host before brig login made that record, so the token is spent; enrolling again needs a new one", d)
	case marker:
		what = "sent nothing"
	}
	if marker {
		return revokedMarker(d, "brig host enroll "+what, tail)
	}
	// A laptop's record holds the policy its runs must obey, and its pin. An
	// enrollment over it would drop both without anyone asking.
	return fmt.Errorf("this host is enrolled with %s by brig login, and its record holds the policy its runs must obey, so brig host enroll %s. brig host status %s shows the record%s", d, what, d, tail)
}

// revokedMarker is the refusal of the marker brig login left with no record
// behind it. It still refuses runs, so neither brig host enroll nor brig host
// leave touches it, but it holds no policy. did is what the verb did.
func revokedMarker(d nofireauth.Deployment, did, tail string) error {
	return fmt.Errorf("%s revoked this host when brig login tried to enroll it, and Brig keeps a marker of that, so %s. Ask an administrator of %s to restore the host, then run brig logout %s and try again%s", d, did, d, d, tail)
}

// waitKeyring runs a keyring call and stops waiting for it when ctx ends. A
// keyring that waits on an unlock prompt nobody sees would hold the command
// without end; a call left running ends with the process.
func waitKeyring[T any](ctx context.Context, f func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := f()
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// errKeyringWait is the refusal of a secret store that did not answer: done
// says what verb did and did not do before it stopped waiting.
func errKeyringWait(verb, done string) error {
	return fmt.Errorf("the secret store that keeps the host record did not answer within %s. If it is the keyring, it is probably locked and waits on an unlock prompt that nobody answers: unlock it. %s, so run %s again once the store answers", probeWait, done, verb)
}

func orNone(s string) string {
	if s == "" {
		return none
	}
	return s
}

// errTokenOnCommandLine is the refusal of such an argument. It quotes none.
func errTokenOnCommandLine() error {
	return cli.Usagef("brig host enroll: an argument holds crenr_, the prefix of an enrollment token, and a command line is visible to every process on this host. Brig did not print it. Put the token in a file whose name does not hold crenr_ and pass --token-file PATH, or pipe it to --token-file -")
}

// tokenOnCommandLine reports whether an argument holds the prefix of an
// enrollment token anywhere. A narrower test, of the value of --token-file
// alone, missed the token glued to the flag (--token-file-crenr_...) or quoted
// with it as one argument, and the flag error then printed the whole argument.
// So a path that holds the prefix is refused too, and the refusal says so.
func tokenOnCommandLine(args []string) bool {
	for _, a := range args {
		if strings.Contains(a, "crenr_") {
			return true
		}
	}
	return false
}

// enrollTrust is the trust stores of the environment that the record keeps.
// There is no person to ask, so a trust store is refused unless --trust-env
// accepts it.
func enrollTrust(accept bool) (map[string]string, error) {
	for _, v := range login.TrustStoreVars {
		if getenv(v) != "" && !accept {
			return nil, fmt.Errorf("%s is set, and brig host enroll has no person to confirm the trust store it names, so Brig sent nothing. Unset %s, or pass --trust-env to accept it and keep it in the host record", v, v)
		}
	}
	if !accept {
		return nil, nil
	}
	return login.TrustFromEnv(getenv)
}

// readToken reads the token from path, or from standard input for "-". It
// reads at most maxTokenFile bytes and trims one trailing newline. No error
// holds what it read.
func readToken(path string) (string, error) {
	var r io.Reader = stdin
	if path == "-" {
		if stdinIsTerminal() {
			return "", errors.New("standard input is a terminal, and Brig does not read a token typed on a screen. Pipe it in, or pass --token-file PATH")
		}
	} else {
		f, err := openTokenFile(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxTokenFile+1))
	if err != nil {
		return "", errors.New("cannot read the enrollment token")
	}
	if len(b) > maxTokenFile {
		return "", fmt.Errorf("the enrollment token is longer than %d KiB", maxTokenFile>>10)
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

// openTokenFile opens a token file that is a regular file, owned by the user
// Brig runs as, that only its owner can read. No error holds the path: a
// person who passes the token in its place, with a quote or a space before it,
// would see it printed. O_NOFOLLOW refuses a symlink instead of following it,
// so the file checked is the file read; O_NONBLOCK keeps a FIFO from holding
// the open, and the check below refuses it.
func openTokenFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, errors.New("the --token-file path is a symlink, and Brig does not follow one to a token")
	}
	if err != nil {
		return nil, fmt.Errorf("cannot open the --token-file path: %s", cause(err))
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
		err = fmt.Errorf("cannot read the --token-file path: %s", cause(err))
	case !fi.Mode().IsRegular():
		err = errors.New("the --token-file path is not a regular file")
	case !ownedBy(fi, euid()):
		// The mode keeps the token from everyone but the file's owner. When the
		// owner is another user, that user can read the token and replace it,
		// so the mode proves nothing. The owner comes from the descriptor, so
		// it is the file read. Root is refused too: root can read any file,
		// and a file of another user is that user's to change.
		err = errors.New("the token file belongs to another user than the one Brig runs as. Make it yours (chown), or pipe the token to --token-file -")
	case fi.Mode().Perm()&0o077 != 0:
		err = fmt.Errorf("the token file can be read by others than its owner (mode %04o). Run chmod 600 on it, or pipe the token to --token-file -", fi.Mode().Perm())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ownedBy reports whether fi, from a stat of an open file, names uid as its
// owner.
func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// cause is a file error without the path it names.
func cause(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return clean(err.Error())
}
