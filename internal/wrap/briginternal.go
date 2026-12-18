package wrap

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	pathpkg "path"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/runtime"
)

// A guest of hull on hvi or of nerdctl reaches its endpoint routes at
// https://brig.internal/<sandbox>/r/<route>. The runtime answers the name
// with the sandbox gateway's own address and diverts its port 443 to the
// broker's divert socket, where the broker serves TLS with a certificate the
// brig CA signs. The guest trusts that CA, and only for brig.internal: the CA
// is constrained to that one name. brig writes the CA certificate into the
// guest, never its key, and leaves the image's own trust store as it is.
// docs/broker.md ("Transports") describes it.

// caBundleSources are where an image keeps its system roots, in the order
// they are tried: Debian and Alpine, Fedora and RHEL, then the rest.
var caBundleSources = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/cert.pem",
}

// caCreateScript creates the CA file $2 empty, root's and 0644, in the
// directory $1, root's and 0755, and removes the bundle $3. Run as another
// user, as in a process sandbox, both are that user's. A link at $1 or
// its parent is refused rather than followed. set -C makes the shell's >
// create the file new, so nothing that reappeared between the rm and the
// create is written through.
const caCreateScript = `set -e; for d in "$(dirname "$1")" "$1"; do [ ! -L "$d" ] || { echo "$d is a link" >&2; exit 1; }; done; ` +
	`mkdir -p -m 0755 "$1"; [ "$(id -u)" != 0 ] || chown root "$1"; chmod 0755 "$1"; rm -f -- "$2" "$3" "$3.new"; umask 022; set -C; : > "$2"`

// guestFileCreateScript creates the file $2 empty, root's and 0644, in the
// directory $1, root's and 0755, as caCreateScript does for the CA, with no
// bundle beside it.
const guestFileCreateScript = `set -e; for d in "$(dirname "$1")" "$1"; do [ ! -L "$d" ] || { echo "$d is a link" >&2; exit 1; }; done; ` +
	`mkdir -p -m 0755 "$1"; [ "$(id -u)" != 0 ] || chown root "$1"; chmod 0755 "$1"; rm -f -- "$2"; umask 022; set -C; : > "$2"`

// guestFileReplaceScript renames the file $1 over $2, in one step, so a
// reader of $2 sees the old file or the new one whole, never a part. A
// directory at $2, or a link to one, is refused: mv would move $1 into it
// and exit 0, leaving $2 as it was.
const guestFileReplaceScript = `[ ! -d "$2" ] || { echo "$2 is a directory" >&2; exit 1; }; mv -f -- "$1" "$2"`

// guestFileDropScript removes the file $1, which a failed write left.
const guestFileDropScript = `rm -f -- "$1"`

// caSizeScript exits non-zero when the file $1 is not $2 bytes. The answer is
// its exit status: urunc's exec can drop the output of a command that exits
// at once, and an empty answer would read as a short file.
const caSizeScript = `[ "$(stat -c %s "$1")" = "$2" ]`

// caBundleScript writes the bundle $1: the first of the root files after $2
// that exists, then the CA file $2. The image's roots come first, so a client
// that reads one file still trusts every site it trusted before. An image with
// none gets the CA alone.
const caBundleScript = `set -e; umask 022; set -C; out="$1"; ca="$2"; shift 2; : > "$out.new"; ` +
	`for f in "$@"; do if [ -f "$f" ]; then cat "$f" >> "$out.new"; echo >> "$out.new"; break; fi; done; ` +
	`cat "$ca" >> "$out.new"; mv -f "$out.new" "$out"`

// checkBrigCA returns ca when it is one PEM certificate of a CA constrained to
// brig.internal, and nothing else: no key, no second block. It is what the
// guest is handed, so anything more is refused rather than written there.
func checkBrigCA(ca string) (string, error) {
	block, rest := pem.Decode([]byte(ca))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
		return "", errors.New("it is not one PEM certificate and nothing else")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	if !cert.IsCA || !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) != 1 ||
		cert.PermittedDNSDomains[0] != injector.BrigInternal {
		return "", fmt.Errorf("it is not a CA constrained to %s", injector.BrigInternal)
	}
	return string(pem.EncodeToMemory(block)), nil
}

// deliverBrigCA writes the brig CA certificate to injector.GuestCAPath, and
// a bundle of the image's own roots followed by it to
// injector.GuestCABundlePath, for a guest that reaches brig.internal. The
// variables of GuestEnv point the guest's TLS clients at them: Node adds the
// CA to its own roots, and OpenSSL, Go, Python requests and git, which take
// one file in place of their roots, read the bundle, so every other site
// still verifies.
//
// Both files are root's and 0644 in a directory of root's, written on every
// exec: the CA is the broker's, and a broker that started again since the
// boot may have made a new one. The certificate goes in on stdin, as a
// credential does, though it is public: one way of writing into the guest.
//
// A process sandbox on Linux has no root to write as: hull refuses a root
// exec into a process instance with shares. Its files are the instance
// user's, in its private directory, at the same paths under it (see
// privatePath), and the variables name them there. The agent can change
// them, which hands it nothing: they are its own trust in brig.internal.
func (c *Config) deliverBrigCA() error {
	if c.brigCA == "" {
		return nil
	}
	ca, bundle := c.privatePath(injector.GuestCAPath), c.privatePath(injector.GuestCABundlePath)
	dir := pathpkg.Dir(ca)
	if c.processIsolation() {
		if err := c.makePrivateDirs(dir); err != nil {
			return err
		}
	}
	if err := c.deliverExec("sh", "-c", caCreateScript, "sh", dir, ca, bundle); err != nil {
		return fmt.Errorf("could not create %s in the sandbox: %w", ca, err)
	}
	if err := c.feedGuestFile(ca, c.brigCA); err != nil {
		return err
	}
	args := append([]string{"sh", "-c", caBundleScript, "sh", bundle, ca}, caBundleSources...)
	if err := c.deliverExec(args...); err != nil {
		return fmt.Errorf("could not write %s in the sandbox: %w", bundle, err)
	}
	return nil
}

// deliverUser is who brig writes its own files in the guest as: root, except
// in a process sandbox, where it is the instance's own user. See
// deliverBrigCA.
func (c *Config) deliverUser() string {
	if c.processIsolation() {
		return ""
	}
	return guestRootUser
}

// deliverExec runs argv in the guest as deliverUser.
func (c *Config) deliverExec(argv ...string) error {
	_, err := c.Runtime.Output(runtime.ExecSpec{Name: c.VMName, User: c.deliverUser(), Cmd: argv})
	return err
}

// feedGuestFile appends body to the guest file path, which exists, on stdin
// and in pieces the runtime can carry, and checks that the file holds what
// was written.
func (c *Config) feedGuestFile(path, body string) error {
	piece := len(body)
	if l, ok := c.Runtime.(runtime.FeedLimiter); ok && l.MaxFeed() > 0 && l.MaxFeed() < piece {
		piece = l.MaxFeed()
	}
	for start := 0; start < len(body); start += piece {
		end := min(start+piece, len(body))
		if err := c.Runtime.Feed(runtime.ExecSpec{Name: c.VMName, User: c.deliverUser(),
			Cmd: []string{"sh", "-c", `cat >> "$1"`, "sh", path}, Stdin: strings.NewReader(body[start:end])}); err != nil {
			return fmt.Errorf("could not write %s in the sandbox: %w", path, err)
		}
	}
	if err := c.deliverExec("sh", "-c", caSizeScript, "sh", path, fmt.Sprint(len(body))); err != nil {
		return fmt.Errorf("%s does not hold the %d bytes written: %w", path, len(body), err)
	}
	return nil
}

// brigInternalRefusal is why this run's guest cannot reach what, a service
// it is handed at brig.internal, or nil. what is the feature as the user
// knows it, with what it is serving. Read-only, so Plan can call it.
//
// It is the check a route in mode endpoint gets, in words of its own: that
// one is about a policy, and this run may have none.
func (c *Config) brigInternalRefusal(what string) error {
	// No runtime is no run path to check, as in routeRefusal.
	if c.Runtime == nil {
		return nil
	}
	// No gateway answers brig.internal to a process sandbox on macOS: it
	// reaches the broker only on its loopback port, which serves routes
	// alone, and a proxy member's gateway diverts nothing.
	if c.macProcess() {
		return fmt.Errorf("%s: a guest service is served at %s, which a process sandbox on macOS does not "+
			"reach: it reaches the broker only on its loopback port, which serves routes alone; run it as a "+
			"microVM (drop --isolation process)", what, injector.BrigInternal)
	}
	if c.Network == NetOffline {
		return fmt.Errorf("%s is served to the guest at %s, which an offline run cannot reach; "+
			"run with --network isolated", what, injector.BrigInternal)
	}
	// hull on Linux routes brig.internal only on hvi. Asked here, as brig
	// policy check asks it, or hull refuses the boot as a policy nothing
	// enforces, on a run that has none. A process sandbox there joins the
	// gateway whatever hypervisor is named, so none is.
	hypervisor := c.hypervisor()
	if c.processIsolation() {
		hypervisor = ""
	}
	err := runtime.RequireGatewayMonitor(runtime.RouteModeProperty(v1alpha1.ModeEndpoint), c.Runtime,
		hypervisor, c.Network.RuntimeNet())
	if err == nil {
		err = c.endpointCheck()
	}
	if err == nil {
		return nil
	}
	why := err.Error()
	var ce *runtime.CapabilityError
	if errors.As(err, &ce) {
		why = ce.Why
		if ce.Err != nil {
			why += ": " + ce.Err.Error()
		}
	}
	return fmt.Errorf("%s is served to the guest at %s, and %s cannot route it: %s; "+
		"it runs on hull with the hvi backend (BRIG_HYPERVISOR=hvi) and on nerdctl with urunc; run there",
		what, injector.BrigInternal, c.routePath(), why)
}
