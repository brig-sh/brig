package injector

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/brig-sh/brig/internal/proc"
	"github.com/brig-sh/brig/internal/runtime"
)

// readyTimeout bounds the wait for a broker brig started to answer. The
// first run of a new binary on macOS can wait on the system's security scan
// for seconds; see gatewayProbeTimeout in internal/runtime.
var readyTimeout = 30 * time.Second

// pollInterval spaces the probes of a broker that is starting or stopping.
const pollInterval = 50 * time.Millisecond

// BinEnv names a brig-broker to run instead of the one beside brig.
const BinEnv = "BRIG_BROKER_BIN"

// Broker is a running broker, as brig found it.
type Broker struct {
	Client Client
	Status Status
	// Added is the answer to the registration Register made.
	Added AddResponse
}

// Running returns the broker serving dir, or false when none is. It starts
// nothing, so brig info and brig doctor can ask it.
func Running(dir string) (*Broker, bool) {
	if _, ok := livePID(dir); !ok {
		return nil, false
	}
	c := Client{Socket: filepath.Join(dir, SocketName)}
	st, err := c.Status()
	if err != nil {
		return nil, false
	}
	return &Broker{Client: c, Status: st}, true
}

// LivePID returns the pid of the broker serving dir, while that process is
// still the one its pid file records. It asks the broker nothing, so a broker
// that does not answer still has one.
func LivePID(dir string) (int, bool) { return livePID(dir) }

// beforeAdd runs between finding the broker and registering with it. A test
// stops the broker there.
var beforeAdd = func() {}

// Register registers s with the broker serving dir, and starts that broker
// when none is running. A broker that was stopping when it was asked, or
// that was gone by then, is waited for and replaced: Forget does not take
// the start lock, so another brig can stop an idle broker after ensure found
// it.
func Register(dir string, s Sandbox) (*Broker, error) {
	b, added, err := register(dir, func(c Client) (AddResponse, error) {
		return c.add(s, storeHeader(SecretStoreSettings(os.Getenv)))
	})
	if err != nil {
		return nil, err
	}
	b.Added = added
	return b, nil
}

// RegisterMCP registers the MCP servers of s with the broker serving dir,
// and starts that broker when none is running, as Register does for routes.
func RegisterMCP(dir string, s MCPSandbox) (*Broker, AddResponse, error) {
	return register(dir, func(c Client) (AddResponse, error) {
		return c.addMCP(s, storeHeader(SecretStoreSettings(os.Getenv)))
	})
}

// register runs add against the broker serving dir, starting one when none
// is running, and replacing one that was stopping or gone by then.
func register(dir string, add func(Client) (AddResponse, error)) (*Broker, AddResponse, error) {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		b, started, err := ensure(dir)
		if err != nil {
			return nil, AddResponse{}, err
		}
		// Checked here and not in ensure, which every broker call goes
		// through: a revocation reads no secret, and refusing it on a store
		// mismatch would fail the kill switch while the sandbox kept its
		// credentials. Checked for a broker this call started too: start
		// returns the status of whatever broker answers, which can be
		// another one that was already serving. For a broker this call
		// started it passes, since that broker has this call's settings.
		if err := sameStore(b.Status, os.Getenv); err != nil {
			return nil, AddResponse{}, err
		}
		beforeAdd()
		added, err := add(b.Client)
		if err == nil {
			return b, added, nil
		}
		// The status read above and the add are two requests, and another
		// broker can take the socket between them. The add carries this
		// call's settings, and the broker refuses one that differs from its
		// own with the message sameStore gives, said here as it is.
		var ref *RefusedError
		if errors.As(err, &ref) && ref.Kind == RefusalStore {
			return nil, AddResponse{}, errors.New(ref.Message)
		}
		if !stopping(err) && !errors.Is(err, ErrNotRunning) {
			// Nothing forgets a sandbox that was never registered, so a
			// broker this run started for it would serve nothing until the
			// next rm --all. IfIdle: another run that registered since
			// keeps it.
			if started {
				_, _ = b.Client.Stop(true)
			}
			return nil, AddResponse{}, err
		}
		last = err
		waitExit(dir)
	}
	return nil, AddResponse{}, last
}

// Forget removes the sandbox id from the broker serving dir, routes and
// services alike, which refuses its tokens from the next request on, and
// stops that broker when nothing is left. It starts nothing: with no broker
// running there is nothing to revoke.
//
// It asks the control socket whatever the pid file says. A revocation that
// trusted a pid check it got wrong would leave every token working, so only
// a socket nobody listens on means no broker, and any other failure is
// returned.
func Forget(dir, id string) error {
	c, ok := controlClient(dir)
	if !ok {
		return nil
	}
	_, remaining, err := forget(c, id)
	if errors.Is(err, ErrNotRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	if remaining == 0 {
		return stopIfIdle(c)
	}
	return nil
}

// forget removes the routes and the services of id. The services removal is
// attempted whatever the routes removal answered, so a refused routes call
// does not leave the services serving; both errors are returned.
//
// remaining counts routes and services together when the broker answered the
// services removal. A broker without services answers 404 and has none to
// revoke, so the routes answer counts.
func forget(c Client, id string) (removed bool, remaining int, err error) {
	r, rerr := c.RemoveSandbox(id)
	if errors.Is(rerr, ErrNotRunning) {
		return false, 0, rerr
	}
	s, serr := c.RemoveServices(id)
	if errors.Is(serr, ErrNotRunning) {
		return false, 0, serr
	}
	if notFound(serr) {
		serr = nil
		s = RemoveResponse{Removed: false, Remaining: r.Remaining}
	}
	if err := errors.Join(rerr, serr); err != nil {
		return false, 0, err
	}
	return r.Removed || s.Removed, s.Remaining, nil
}

// notFound is a refusal with 404: the broker has no such endpoint, or no
// such sandbox there.
func notFound(err error) bool {
	var ref *RefusedError
	return errors.As(err, &ref) && ref.Status == http.StatusNotFound
}

// ForgetRoutes removes the routes of sandbox id from the broker serving dir
// and keeps its services registered. An exec of a running sandbox whose
// policy was detached calls it: its route tokens are refused, and the service
// token of another exec's agent stays valid. It starts nothing, and stops the
// broker when nothing is left: the broker counts routes and services in
// remaining, and one without services has routes alone to count, so 0 is
// idle on either.
func ForgetRoutes(dir, id string) error {
	c, ok := controlClient(dir)
	if !ok {
		return nil
	}
	r, err := c.RemoveSandbox(id)
	if errors.Is(err, ErrNotRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Remaining == 0 {
		return stopIfIdle(c)
	}
	return nil
}

// ForgetService removes the sandbox id from the services of kind on the
// broker serving dir, and stops that broker when nothing is left.
//
// A 404 is nothing to revoke only when the broker says so: the kind is not
// one it serves, or the sandbox is not registered for it. A broker older than
// guest services does not have the path at all; it is asked for its status,
// and is nothing to revoke only when it lists no registration of id for kind.
// Any other refusal is returned, so a revocation that did not happen never
// reads as done.
func ForgetService(dir, kind, id string) error {
	c, ok := controlClient(dir)
	if !ok {
		return nil
	}
	r, err := c.RemoveService(kind, id)
	if errors.Is(err, ErrNotRunning) {
		return nil
	}
	var ref *RefusedError
	if errors.As(err, &ref) && ref.Status == http.StatusNotFound {
		return serviceNotFound(c, ref, kind, id)
	}
	if err != nil {
		return err
	}
	if r.Remaining == 0 {
		return stopIfIdle(c)
	}
	return nil
}

// unroutedMessage is what a broker's mux answers, with 404, for a path it
// does not have.
const unroutedMessage = "404 page not found"

// serviceNotFound is nil when the 404 ref, to the removal of id from kind,
// leaves nothing to revoke, and ref otherwise.
func serviceNotFound(c Client, ref *RefusedError, kind, id string) error {
	switch ref.Message {
	case NoServiceMessage(kind), NotRegisteredMessage(kind, id):
		return nil
	case unroutedMessage:
		st, err := c.Status()
		if errors.Is(err, ErrNotRunning) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w; and its status: %w", ref, err)
		}
		if slices.Contains(st.Services[kind], id) {
			return fmt.Errorf("%w, and lists sandbox %s for %s", ref, id, kind)
		}
		return nil
	}
	return ref
}

// ForgetAll removes every sandbox the broker serving dir has registered,
// and stops it. It returns the ids it removed. brig rm --all calls it after
// its own removals, for the sandboxes no runtime lists any more.
func ForgetAll(dir string) ([]string, error) {
	c, ok := controlClient(dir)
	if !ok {
		return nil, nil
	}
	st, err := c.Status()
	if errors.Is(err, ErrNotRunning) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Status lists route sandboxes in Sandboxes; a sandbox with only a
	// service registered is in Services alone, and would keep its service
	// token and the broker.
	seen := map[string]bool{}
	var ids []string
	for _, id := range st.Sandboxes {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, list := range st.Services {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	var removed []string
	for _, id := range ids {
		gone, _, err := forget(c, id)
		if errors.Is(err, ErrNotRunning) {
			return removed, nil
		}
		if err != nil {
			return removed, err
		}
		if gone {
			removed = append(removed, id)
		}
	}
	return removed, stopIfIdle(c)
}

// controlClient is the client of the control socket of dir, and false when
// no broker can listen there: a path too long for a unix socket is one
// Register refused to start a broker on.
func controlClient(dir string) (Client, bool) {
	sock := filepath.Join(dir, SocketName)
	return Client{Socket: sock}, len(sock) <= sockaddrUnMax
}

// stopIfIdle stops a broker with no sandbox left. IfIdle: a run that
// registered a sandbox since the removal keeps the broker it registered
// with.
func stopIfIdle(c Client) error {
	if _, err := c.Stop(true); err != nil && !errors.Is(err, ErrNotRunning) {
		return err
	}
	return nil
}

// ensure returns the running broker, starting one when none is running, and
// reports whether it started it.
//
// The check and the start happen under the start lock, so two runs started
// at once start one broker, and the second finds the first.
func ensure(dir string) (*Broker, bool, error) {
	if err := prepareDir(dir); err != nil {
		return nil, false, err
	}
	sock := filepath.Join(dir, SocketName)
	if len(sock) > sockaddrUnMax {
		return nil, false, fmt.Errorf("the credential broker's socket %s is %d bytes, and a unix socket path is at "+
			"most %d; point BRIG_STATE_DIR at a shorter directory", sock, len(sock), sockaddrUnMax)
	}
	unlock, err := lockStart(dir)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	c := Client{Socket: sock}
	if pid, ok := livePID(dir); ok {
		if st, err := waitAnswer(c, pid); err == nil {
			return &Broker{Client: c, Status: st}, false, nil
		}
		// A broker on its way out answers nothing and then exits.
		waitExit(dir)
		if pid, ok := livePID(dir); ok {
			return nil, false, fmt.Errorf("the credential broker (pid %d) is running and does not answer on %s; "+
				"see %s", pid, sock, filepath.Join(dir, LogName))
		}
	}
	bin, err := Bin()
	if err != nil {
		return nil, false, err
	}
	st, err := start(bin, dir)
	if err != nil {
		return nil, false, err
	}
	return &Broker{Client: c, Status: st}, true, nil
}

// sockaddrUnMax is what a unix socket path fits in on macOS, counting the
// trailing NUL.
const sockaddrUnMax = 103

// lockStart takes the start lock of dir, waiting for another brig that holds
// it, and returns its release.
func lockStart(dir string) (func(), error) {
	path := filepath.Join(dir, StartLockName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %w", path, err)
	}
	deadline := time.Now().Add(readyTimeout + 5*time.Second)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("another brig has been starting the credential broker for too long; "+
				"see %s: %w", filepath.Join(dir, LogName), err)
		}
		time.Sleep(pollInterval)
	}
}

// prepareDir creates the broker directory when it is missing, and refuses
// one that is not brig's own. The host directory above it is checked before
// anything is created, so nothing is written through a link.
func prepareDir(dir string) error {
	if err := runtime.CheckHostDirLinks(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return CheckDir(dir)
}

// PortHeldError is a broker that could not start because another process
// holds the port recorded in its directory.
type PortHeldError struct {
	Port int
	Dir  string
}

func (e *PortHeldError) Error() string {
	return fmt.Sprintf("%s, 127.0.0.1:%d, so brig refuses the run. brig does not move the broker to another "+
		"port: a client of that port sends its session tokens to whatever listens there. Find the "+
		"process with `lsof -nP -iTCP:%d -sTCP:LISTEN` and stop it, or remove %s so that the next run "+
		"picks a new port",
		PortHeldMessage, e.Port, e.Port, filepath.Join(e.Dir, PortName))
}

// start runs brig-broker on dir and waits for it to answer. It runs another
// when the first lost the broker lock to one that was on its way out.
func start(bin, dir string) (Status, error) {
	logPath := filepath.Join(dir, LogName)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return Status{}, fmt.Errorf("could not open the broker log: %w", err)
	}
	defer func() { _ = logFile.Close() }()
	cmd, exited, offset, err := spawn(bin, dir, logFile)
	if err != nil {
		return Status{}, err
	}

	c := Client{Socket: filepath.Join(dir, SocketName)}
	deadline := time.Now().Add(readyTimeout)
	for time.Now().Before(deadline) {
		if st, err := c.Status(); err == nil {
			return st, nil
		}
		if exited == nil {
			// The broker that held the lock may have been stopping: it
			// removes its pid file before it releases the lock, so ensure
			// found none running, and the one started here lost to it and
			// exited. Nothing would ever answer, and the run would wait out
			// readyTimeout and fail. A holder that is still starting has no
			// pid file either, and another start loses to it again, which
			// changes nothing.
			if _, ok := livePID(dir); !ok {
				if cmd, exited, offset, err = spawn(bin, dir, logFile); err != nil {
					return Status{}, err
				}
			}
		}
		select {
		case <-exited:
			said := logSince(logPath, offset)
			if strings.Contains(said, PortHeldMessage) {
				port, _ := recordedPort(dir)
				return Status{}, &PortHeldError{Port: port, Dir: dir}
			}
			// Another broker holds the directory: one started by hand, or
			// by a brig that took no start lock, or one that is stopping.
			// Wait for it to answer or to be gone.
			if !strings.Contains(said, "another broker is serving") {
				return Status{}, fmt.Errorf("the credential broker exited: %s", firstLine(said))
			}
			exited = nil
			time.Sleep(pollInterval)
		case <-time.After(pollInterval):
		}
	}
	if exited != nil {
		_ = cmd.Process.Kill()
	}
	return Status{}, fmt.Errorf("the credential broker did not answer within %s; see %s",
		readyTimeout, logPath)
}

// spawn runs one brig-broker on dir with its output on logFile. exited is
// closed when it exits, and offset is where in the log its output begins, so
// what an earlier one wrote is not read as its own.
func spawn(bin, dir string, logFile *os.File) (cmd *exec.Cmd, exited chan struct{}, offset int64, err error) {
	offset, _ = logFile.Seek(0, io.SeekEnd)
	cmd = exec.Command(bin, "--dir", dir)
	// What it writes before it opens its own log, a refusal to start
	// included, lands here for brig to read.
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.Dir = "/"
	// brig's own environment can hold the credentials a run forwards, and
	// the broker needs none of them.
	cmd.Env = brokerEnv()
	// The broker serves sandboxes after this brig exits, so it does not take
	// the terminal's signals with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, nil, 0, fmt.Errorf("could not start the credential broker %s: %w", bin, err)
	}
	exited = make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	return cmd, exited, offset, nil
}

// recordedPort is the port in the port file of dir.
func recordedPort(dir string) (int, error) {
	blob, err := os.ReadFile(filepath.Join(dir, PortName))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(blob)))
}

// brokerEnv is the whole environment of the broker. HOME and USER are what
// security(1) needs to find the login keychain. On Linux the store is the
// Secret Service on the session bus, which DBUS_SESSION_BUS_ADDRESS and
// XDG_RUNTIME_DIR name. BRIG_STATE_DIR places what a guest service keeps,
// which the broker must find where brig does; it names a directory, not a
// credential. The proxy and trust-store variables (HelperEnvNames) are for
// the MCP credential helper the broker runs, which reaches the network as
// brig does. They are passed under HelperEnvPrefix, never under their own
// names: Go reads those for the broker's own transports, the renewal of a
// route credential included, and for the system roots on Linux, so a proxy
// or CA set in the shell that started the broker could read route
// credentials.
func brokerEnv() []string {
	var env []string
	for _, k := range BrokerEnvNames() {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for _, k := range HelperEnvNames() {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, HelperEnvPrefix+k+"="+v)
		}
	}
	return env
}

// secretStoreEnvNames are the settings that select the secret store. The
// broker opens the store to read a route's credential and to write a renewed
// one back, and the MCP credential helper opens it to read the login token.
// Without them both would open the system keyring on a host that chose
// another store: a route would be served from the wrong store, a renewal
// would land in it, and on a server with no keyring every stored secret
// would fail to read.
//
// The broker opens its store once, at start, so they hold for its whole
// life: it records them in its status, and register refuses to hand a run a
// running broker whose settings differ from the run's (see sameStore). The
// registration carries them too, and the broker refuses it when they differ
// from its own (see SecretStoreHeader).
// They are spelled here because this package does not link the secret
// store; a test in cmd/brig-broker, which links both, fails when the two
// lists differ.
var secretStoreEnvNames = []string{"BRIG_SECRET_STORE", "BRIG_SECRET_STORE_GCP_PROJECT", "BRIG_SECRET_STORE_PREFIX"}

// keyringIsUnset maps BRIG_SECRET_STORE=keyring to unset, the same store.
func keyringIsUnset(v string) string {
	if v == "keyring" {
		return ""
	}
	return v
}

// SecretStoreSettings returns the secret store settings getenv sets, by name,
// or nil when none is set. The broker records them in its status at start.
func SecretStoreSettings(getenv func(string) string) map[string]string {
	var m map[string]string
	for _, k := range secretStoreEnvNames {
		if v := getenv(k); v != "" {
			if m == nil {
				m = map[string]string{}
			}
			m[k] = v
		}
	}
	return m
}

// sameStore refuses a running broker whose secret store settings differ from
// the ones getenv reads. Only a run's registration asks: a revocation, a
// reinstatement and a read of the revocations go to whatever broker runs.
// Without it a second run with another BRIG_SECRET_STORE, project or prefix
// was served from, and renewed into, the store the first run chose. The
// running broker is not stopped: other sandboxes may be using it.
func sameStore(st Status, getenv func(string) string) error {
	return SecretStoreMismatch(st.PID, st.SecretStore, SecretStoreSettings(getenv))
}

// SecretStoreMismatch returns nil when had, the secret store settings the
// broker with pid was started with, and want, a caller's, select the same
// store, and otherwise the error that names the first setting that differs
// and both its values. brig asks it of a broker's status before it
// registers, and the broker asks it of the settings a registration carries,
// so the two sides cannot disagree. An unset setting equals an unset one,
// and BRIG_SECRET_STORE=keyring equals unset, since both select the keyring.
// When both select the keyring the project and the prefix are not compared:
// the keyring ignores them, so a stray BRIG_SECRET_STORE_PREFIX in one shell
// would refuse a run the same store serves.
func SecretStoreMismatch(pid int, had, want map[string]string) error {
	const store = "BRIG_SECRET_STORE"
	if keyringIsUnset(had[store]) == "" && keyringIsUnset(want[store]) == "" {
		return nil
	}
	for _, k := range secretStoreEnvNames {
		h, w := had[k], want[k]
		if k == store {
			h, w = keyringIsUnset(h), keyringIsUnset(w)
		}
		if h == w {
			continue
		}
		show := func(v string) string {
			if v == "" {
				return k + " unset"
			}
			return k + "=" + v
		}
		return fmt.Errorf("the credential broker (pid %d) was started with %s, and this brig has %s. The broker opens "+
			"its secret store once, so it would serve this run's credentials from the other store and renew them into "+
			"it. Stop the running sandboxes that use the other store first (brig rm); the broker stops with the last "+
			"of them, and the next run starts one with these settings",
			pid, show(had[k]), show(want[k]))
	}
	return nil
}

// SecretStoreHeader carries a registration's secret store settings to the
// broker, encoded by EncodeSecretStore. It is a header and not a field of
// the body: the broker refuses a body with a field it does not know, so a
// broker from an older brig would refuse every registration that carried
// one, while it ignores a header. A brig older than the header sends none,
// and the broker accepts a registration without it.
const SecretStoreHeader = "X-Brig-Secret-Store"

// EncodeSecretStore is the SecretStoreHeader value of settings: every
// setting by name, an unset one empty, so the value is never empty and holds
// no byte a header cannot.
func EncodeSecretStore(settings map[string]string) string {
	q := url.Values{}
	for _, k := range secretStoreEnvNames {
		q.Set(k, settings[k])
	}
	return q.Encode()
}

// ParseSecretStore reads a SecretStoreHeader value back into settings, the
// unset ones left out, as SecretStoreSettings leaves them.
func ParseSecretStore(v string) (map[string]string, error) {
	q, err := url.ParseQuery(v)
	if err != nil {
		return nil, fmt.Errorf("the %s header is not one brig sends: %w", SecretStoreHeader, err)
	}
	return SecretStoreSettings(q.Get), nil
}

// BrokerEnvNames are the variables brokerEnv passes under their own names,
// and the broker passes on to the MCP credential helper.
func BrokerEnvNames() []string {
	names := []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "BRIG_STATE_DIR"}
	names = append(names, secretStoreEnvNames...)
	if goruntime.GOOS == "linux" {
		names = append(names, "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
	}
	return names
}

// HelperEnvPrefix is the prefix under which brokerEnv passes each of
// HelperEnvNames. The broker gives them back their own names in the
// environment of the MCP credential helper alone.
const HelperEnvPrefix = "BRIG_HELPER_"

// HelperEnvNames are the proxy and trust-store variables brokerEnv passes
// under HelperEnvPrefix, for the MCP credential helper.
func HelperEnvNames() []string {
	return []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
		"SSL_CERT_FILE", "SSL_CERT_DIR"}
}

// Bin finds brig-broker: BRIG_BROKER_BIN, then beside the brig that runs,
// then on PATH.
func Bin() (string, error) {
	if bin := os.Getenv(BinEnv); bin != "" {
		if _, err := os.Stat(bin); err != nil {
			return "", fmt.Errorf("%s names %s, which is not there: %w", BinEnv, bin, err)
		}
		return bin, nil
	}
	if self, err := os.Executable(); err == nil {
		dirs := []string{filepath.Dir(self)}
		if real, err := filepath.EvalSymlinks(self); err == nil {
			dirs = append(dirs, filepath.Dir(real))
		}
		for _, d := range dirs {
			p := filepath.Join(d, "brig-broker")
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
				return p, nil
			}
		}
	}
	if p, err := exec.LookPath("brig-broker"); err == nil {
		return p, nil
	}
	return "", errors.New("brig-broker, which serves routes, is not installed beside brig or on PATH; " +
		"reinstall brig, or name it with " + BinEnv)
}

// waitAnswer gives a live broker the time a starting one needs to answer.
func waitAnswer(c Client, pid int) (Status, error) {
	deadline := time.Now().Add(readyTimeout)
	for {
		st, err := c.Status()
		if err == nil || time.Now().After(deadline) || !pidAlive(pid) {
			return st, err
		}
		time.Sleep(pollInterval)
	}
}

// waitExit waits for a broker that is stopping to be gone.
func waitExit(dir string) {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := livePID(dir); !ok {
			return
		}
		time.Sleep(pollInterval)
	}
}

// PIDLine is the content of the pid file: the pid and the start time the
// system reports for it. A pid alone can be reused by an unrelated process.
func PIDLine(pid int, start string) string { return strconv.Itoa(pid) + " " + start + "\n" }

// livePID returns the pid in the pid file when that process is still the one
// recorded there.
func livePID(dir string) (int, bool) {
	blob, err := os.ReadFile(filepath.Join(dir, PIDName))
	if err != nil {
		return 0, false
	}
	f, start, _ := strings.Cut(strings.TrimSpace(string(blob)), " ")
	pid, err := strconv.Atoi(f)
	if err != nil || pid <= 1 || start == "" {
		return 0, false
	}
	now, err := ProcessStart(pid)
	if err != nil || now != start {
		return 0, false
	}
	return pid, true
}

func pidAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

// ProcessStart is the start time the system records for pid, the same
// whatever the locale of the process that reads it.
func ProcessStart(pid int) (string, error) { return proc.StartTime(pid) }

// logSince is what the broker wrote to its log after offset.
func logSince(path string, offset int64) string {
	blob, err := os.ReadFile(path)
	if err != nil || int64(len(blob)) < offset {
		return ""
	}
	return strings.TrimSpace(string(blob[offset:]))
}

func firstLine(s string) string {
	if s == "" {
		return "it wrote nothing"
	}
	line, _, _ := strings.Cut(s, "\n")
	return line
}

// Revoke removes the sandbox id from the broker serving dir and records its
// revocation there, so every registration of it is refused until Reinstate.
// It starts a broker when none is running, since only the broker writes the
// record, and stops that broker again when no sandbox is registered.
func Revoke(dir, id string, r RevokeRequest) (RevokeResponse, error) {
	return withBroker(dir, func(c Client) (RevokeResponse, error) { return c.Revoke(id, r) })
}

// EndRoutes ends routes of the sandbox id with the broker serving dir. It
// starts no broker: one that does not run serves no route and holds no token,
// and a broker started for this would have the sandbox not registered. That
// is ErrNotRunning, and the caller asks again, since the sandbox may register
// again.
func EndRoutes(dir, id string, r EndRoutesRequest) error {
	if _, ok := livePID(dir); !ok {
		return ErrNotRunning
	}
	_, err := Client{Socket: filepath.Join(dir, SocketName)}.EndRoutes(id, r)
	return err
}

// Reinstate lifts the revocation of the sandbox id. A running broker is asked,
// since it holds what it loaded at start whatever the file says now. With no
// broker and no revocation file in dir there is nothing to lift, and no broker
// is started.
func Reinstate(dir, id string) (ReinstateResponse, error) {
	if !noRevocations(dir) {
		return withBroker(dir, func(c Client) (ReinstateResponse, error) { return c.Reinstate(id) })
	}
	return ReinstateResponse{}, nil
}

// ReinstateBoot lifts the revocation of the sandbox id when it is scoped to
// a boot, and leaves a lasting one. A fresh boot of the sandbox calls it,
// since the boot the revocation was for has ended. Like Reinstate, it starts
// no broker when none runs and dir has no revocation file.
//
// A broker older than the scope answers the path 404. It refuses a scoped
// revoke, so it holds no revocation this would lift, and the 404 is nothing
// to lift.
//
// before is when the old boot ended. A revocation recorded after it is for a
// boot another run made since, and stays. See Client.ReinstateBoot.
func ReinstateBoot(dir, id string, before time.Time) (ReinstateResponse, error) {
	if noRevocations(dir) {
		return ReinstateResponse{}, nil
	}
	return withBroker(dir, func(c Client) (ReinstateResponse, error) {
		got, err := c.ReinstateBoot(id, before)
		if notFound(err) {
			return ReinstateResponse{}, nil
		}
		return got, err
	})
}

// GrantRoute places g as the credential of route of the sandbox id, with
// the broker serving dir. It starts no broker, and is ErrNotRunning when
// none runs: a grant is for a registered sandbox, and a broker started for
// the call would have none. It does not stop the broker either, which holds
// the grant in its memory alone.
func GrantRoute(dir, id, route string, g GrantRequest) (GrantResponse, error) {
	c, ok := controlClient(dir)
	if !ok {
		return GrantResponse{}, ErrNotRunning
	}
	return c.GrantRoute(id, route, g)
}

// GrantMCP places g as the credential of the MCP server of the sandbox id,
// as GrantRoute does for a route.
func GrantMCP(dir, id, server string, g GrantRequest) (GrantResponse, error) {
	c, ok := controlClient(dir)
	if !ok {
		return GrantResponse{}, ErrNotRunning
	}
	return c.GrantMCP(id, server, g)
}

// Ungrant revokes the grant grantID of the sandbox id with the broker
// serving dir. Like GrantRoute it starts no broker: one that is not running
// holds no grant.
func Ungrant(dir, id, grantID string) (UngrantResponse, error) {
	c, ok := controlClient(dir)
	if !ok {
		return UngrantResponse{}, ErrNotRunning
	}
	return c.Ungrant(id, grantID)
}

// noRevocations is whether dir has no broker running and no revocation file,
// so there is no revocation to ask about.
func noRevocations(dir string) bool {
	if _, ok := livePID(dir); ok {
		return false
	}
	_, err := os.Lstat(filepath.Join(dir, RevokedName))
	return errors.Is(err, os.ErrNotExist)
}

// Revocations lists the revoked sandboxes of the broker serving dir. It lists
// none when no broker runs and dir has no revocation file. A running broker
// is asked, since it holds what it loaded at start whatever the file says
// now. Otherwise it starts a broker to read the file, as Revoke does, and
// stops it again when it is idle.
func Revocations(dir string) ([]Revocation, error) {
	if noRevocations(dir) {
		return nil, nil
	}
	return withBroker(dir, func(c Client) ([]Revocation, error) {
		st, err := c.Status()
		return st.Revoked, err
	})
}

// withBroker runs call against the broker serving dir, starting one when
// none is running, and then stops it when it is idle.
//
// A broker that agreed to stop is waited for until it has exited. It still
// answers for a moment after it agreed, so a call right after this one, such
// as a host agent reading back the revocation it just sent, would find it
// alive, take it for the running broker, and have its request reset as it
// exits.
func withBroker[T any](dir string, call func(Client) (T, error)) (T, error) {
	var zero T
	b, _, err := ensure(dir)
	if err != nil {
		return zero, err
	}
	out, err := call(b.Client)
	if err != nil {
		return zero, err
	}
	stopping, err := b.Client.Stop(true)
	if err != nil && !errors.Is(err, ErrNotRunning) {
		return out, err
	}
	if stopping {
		waitExit(dir)
	}
	return out, nil
}
