// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/secret"
)

var enrollToken = "crenr_" + strings.Repeat("B", 42) + "_"

type enrollEnv struct {
	url, tokenFile string
	store          hostlease.Store
	hits           atomic.Int32
	// onRequest runs when the deployment gets the request, before it answers.
	onRequest func()
	status    int
	body      string
	key       compsigtest.Key
}

// newEnroll is a fake deployment that answers the enrollment with a 201 under
// key, the seams of brig host, and a token file only its owner can read. recs
// makes the records the host already holds, for the deployment's URL.
func newEnroll(t *testing.T, recs func(url string) []hostlease.HostRecord) *enrollEnv {
	t.Helper()
	e := &enrollEnv{status: 201, key: compsigtest.GenerateKey(t)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		if e.onRequest != nil {
			e.onRequest()
		}
		w.WriteHeader(e.status)
		if e.body != "" {
			w.Write([]byte(e.body))
			return
		}
		b, _ := json.Marshal(map[string]any{
			"connector": map[string]any{"id": "c-7", "host": "web-1", "team": "sre",
				"environment": map[string]any{"id": "5d0c1a52-3f0e-4b1b-9a55-0c6f1f7f2b11", "name": "prod", "production": false}},
			"host_key": secretKey,
			"signing":  map[string]any{"key_id": e.key.KeyID(), "algorithm": compsig.Algorithm, "public_key": base64.StdEncoding.EncodeToString(e.key.Public)},
		})
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	e.url = canon(t, srv.URL)
	var held []hostlease.HostRecord
	if recs != nil {
		held = recs(e.url)
	}
	setup(t, false, held...)
	e.store, _ = openStore()
	od, os_, ot := enrollDeps, stdin, stdinIsTerminal
	t.Cleanup(func() { enrollDeps, stdin, stdinIsTerminal = od, os_, ot })
	enrollDeps = func() hostlease.Deps {
		return hostlease.Deps{Hostname: func() (string, error) { return "web-1", nil }, MachineID: func() (string, error) { return "M1", nil },
			HardwareSerial: func() string { return "" }, Version: "t"}
	}
	stdinIsTerminal = func() bool { return false }
	e.tokenFile = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(e.tokenFile, []byte(enrollToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *enrollEnv) run(args ...string) (string, error) {
	var out bytes.Buffer
	err := hostCmd(&out, append([]string{"enroll"}, args...))
	return out.String(), err
}

func managedRec(url string) hostlease.HostRecord {
	r := rec(url, true, "sre")
	r.Managed, r.Environment, r.Contain = true, "prod", hostlease.ContainAccepted
	return r
}

// noSecret fails when s holds the token, the host key or the host's own key.
func noSecret(t *testing.T, what, s string, rec hostlease.HostRecord) {
	t.Helper()
	for _, secret := range []string{enrollToken, enrollToken[6:20], secretKey, rec.ReportingKey} {
		if secret != "" && strings.Contains(s, secret) {
			t.Errorf("%s holds a secret: %q", what, s)
		}
	}
}

func TestEnrollKeepsAManagedRecordAndSaysWhatItMeans(t *testing.T) {
	e := newEnroll(t, nil)
	out, err := e.run(e.url, "--token-file", e.tokenFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, err := e.store.Load(e.url)
	if err != nil || !got.Managed || got.Environment != "prod" || got.Team != "sre" || got.Contain != hostlease.ContainAccepted ||
		got.HostKey != secretKey || got.SigningKeyID != e.key.KeyID() || got.Trust != nil {
		t.Fatalf("record = %+v, %v", got, err)
	}
	for _, w := range []string{"web-1", "managed host", "c-7", "sre", "prod", e.key.KeyID() + " (pinned)", "user-readable", "may now stop sandboxes",
		"remove them, which deletes each sandbox and the guest home", "revoke their credentials", "create a sandbox on it, which boots under the deployment's sandbox policy",
		"gets the credentials its profile names, from the secret store of the user the agent runs as and from the environment of its service",
		"it chooses which of those credentials reach a sandbox it creates", "run a command in a sandbox it created", "brig host serve " + e.url + " runs this host's agent.\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "uses this record yet") {
		t.Errorf("output says that no command uses the record:\n%s", out)
	}
	noSecret(t, "output", out, got)
	stored, _ := json.Marshal(got)
	if strings.Contains(string(stored), "crenr_") {
		t.Error("the record holds the token")
	}
	for _, kv := range os.Environ() {
		if strings.Contains(kv, "crenr_") {
			t.Error("the process environment holds the token")
		}
	}

	// Standard input that is not a terminal reads the token too.
	stdin = strings.NewReader(enrollToken)
	if out, err := e.run(e.url, "--token-file", "-"); err != nil {
		t.Fatalf("stdin: %v\n%s", err, out)
	}
}

// Every one of these is refused before any request, with no token shown.
func TestEnrollRefusesBeforeAnyRequest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prep  func(t *testing.T, e *enrollEnv) []string
		want  string
		usage bool
	}{
		{"a token as the URL", func(t *testing.T, e *enrollEnv) []string { return []string{enrollToken} }, "--token-file", true},
		{"a token as a flag value", func(t *testing.T, e *enrollEnv) []string { return []string{e.url, "--trust-env=" + enrollToken} }, "--token-file", true},
		{"a token as the token file", func(t *testing.T, e *enrollEnv) []string {
			return []string{e.url, "--token-file", enrollToken}
		}, "--token-file", true},
		{"a token as the token file, after =", func(t *testing.T, e *enrollEnv) []string {
			return []string{e.url, "-token-file=" + enrollToken + " "}
		}, "--token-file", true},
		{"a token with a space before it as the token file", func(t *testing.T, e *enrollEnv) []string {
			return []string{e.url, "--token-file", " " + enrollToken}
		}, "Brig did not print it", true},
		{"a quoted token as the token file", func(t *testing.T, e *enrollEnv) []string {
			return []string{e.url, "--token-file=\"" + enrollToken + "\""}
		}, "Brig did not print it", true},
		{"no token file", func(t *testing.T, e *enrollEnv) []string { return []string{e.url} }, "usage", true},
		{"no URL", func(t *testing.T, e *enrollEnv) []string { return []string{"--token-file", e.tokenFile} }, "usage", true},
		{"plain http", func(t *testing.T, e *enrollEnv) []string {
			return []string{"http://cr.example.com", "--token-file", e.tokenFile}
		}, "https", false},
		{"a file others can read", func(t *testing.T, e *enrollEnv) []string {
			os.Chmod(e.tokenFile, 0o640)
			return []string{e.url, "--token-file", e.tokenFile}
		}, "others than its owner", false},
		{"a symlink", func(t *testing.T, e *enrollEnv) []string {
			link := filepath.Join(t.TempDir(), "link")
			os.Symlink(e.tokenFile, link)
			return []string{e.url, "--token-file", link}
		}, "symlink", false},
		{"a FIFO", func(t *testing.T, e *enrollEnv) []string {
			fifo := filepath.Join(t.TempDir(), "fifo")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Skip(err)
			}
			return []string{e.url, "--token-file", fifo}
		}, "not a regular file", false},
		{"a missing file", func(t *testing.T, e *enrollEnv) []string { return []string{e.url, "--token-file", e.tokenFile + ".x"} }, "cannot open", false},
		{"a file over 4 KiB", func(t *testing.T, e *enrollEnv) []string {
			os.WriteFile(e.tokenFile, []byte(enrollToken+strings.Repeat("\n", 4096)), 0o600)
			return []string{e.url, "--token-file", e.tokenFile}
		}, "longer than 4 KiB", false},
		{"a malformed token", func(t *testing.T, e *enrollEnv) []string {
			os.WriteFile(e.tokenFile, []byte(enrollToken+"\n\n"), 0o600)
			return []string{e.url, "--token-file", e.tokenFile}
		}, "base64url", false},
		{"a terminal on standard input", func(t *testing.T, e *enrollEnv) []string {
			stdinIsTerminal = func() bool { return true }
			stdin = strings.NewReader(enrollToken)
			return []string{e.url, "--token-file", "-"}
		}, "terminal", false},
		{"a trust store with no --trust-env", func(t *testing.T, e *enrollEnv) []string {
			getenv = func(k string) string {
				if k == "SSL_CERT_DIR" {
					return "/etc/ssl/other"
				}
				return ""
			}
			return []string{e.url, "--token-file", e.tokenFile}
		}, "SSL_CERT_DIR is set", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnroll(t, nil)
			out, err := e.run(tc.prep(t, e)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q in it", err, tc.want)
			}
			if isUsage := cli.ExitCode(err) == 2; isUsage != tc.usage {
				t.Errorf("usage error = %v, want %v", isUsage, tc.usage)
			}
			noSecret(t, "error", err.Error()+out, hostlease.HostRecord{})
			if e.hits.Load() != 0 {
				t.Error("a request was sent")
			}
			if _, err := e.store.Load(e.url); !errors.Is(err, hostlease.ErrNotFound) {
				t.Errorf("a record was kept: %v", err)
			}
		})
	}
}

// An argument that holds the token's prefix anywhere is refused before the
// flags are parsed, whatever its shape, and no part of it reaches standard
// output or standard error. A path that holds the prefix is refused too, and
// the refusal says that the file's name must not hold it.
func TestEnrollRefusesTheTokenPrefixInAnyArgument(t *testing.T) {
	for _, tc := range []struct{ name, arg string }{
		{"glued to the flag", "--token-file-" + enrollToken},
		{"glued to the single-dash flag", "-token-file" + enrollToken},
		{"flag and token quoted as one argument", "--token-file " + enrollToken},
		{"after =", "--token-file=" + enrollToken},
		{"after = with a space", "--token-file= " + enrollToken},
		{"a path whose name holds the prefix", "--token-file=/srv/keys/crenr_web-1"},
		{"a path with the prefix inside a name", "--token-file=/srv/keys/xcrenr_web-1.txt"},
		{"an unknown flag", "--tokenfile=" + enrollToken},
		{"a value of --trust-env", "--trust-env=" + enrollToken},
		{"the URL", enrollToken},
		{"inside the URL", "https://cr.example.com/?t=" + enrollToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnroll(t, nil)
			// An argument that stands for the token file is the only one.
			args := []string{e.url, "--token-file", e.tokenFile, tc.arg}
			if strings.HasPrefix(strings.TrimLeft(tc.arg, "-"), "token") {
				args = []string{e.url, tc.arg}
			}
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			oldStderr := os.Stderr
			os.Stderr = w
			out, err := e.run(args...)
			os.Stderr = oldStderr
			w.Close()
			stderr, _ := io.ReadAll(r)
			r.Close()
			if err == nil || cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "Brig did not print it") || !strings.Contains(err.Error(), "whose name does not hold crenr_") {
				t.Fatalf("err = %v", err)
			}
			_, after, _ := strings.Cut(tc.arg, "crenr_")
			for stream, got := range map[string]string{"standard output": out, "standard error": string(stderr), "the error": err.Error()} {
				noSecret(t, stream, got, hostlease.HostRecord{})
				if strings.Contains(got, tc.arg) || (after != "" && strings.Contains(got, "crenr_"+after[:min(len(after), 5)])) {
					t.Errorf("%s holds the argument: %q", stream, got)
				}
			}
			if e.hits.Load() != 0 {
				t.Error("a request was sent")
			}
		})
	}
}

// A token file that belongs to another user than the one Brig runs as is
// refused before any request, root included, from the stat of the file that
// was opened. A test cannot chown, so it changes the expected owner instead.
func TestEnrollRefusesATokenFileOfAnotherUser(t *testing.T) {
	mine := os.Geteuid()
	for _, tc := range []struct {
		name string
		uid  int
	}{
		{"another user", mine + 1},
		{"root, reading a file of another user", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.uid == mine {
				t.Skip("the test runs as root, whose file this is")
			}
			e := newEnroll(t, nil)
			old := euid
			euid = func() int { return tc.uid }
			t.Cleanup(func() { euid = old })
			out, err := e.run(e.url, "--token-file", e.tokenFile)
			if err == nil || !strings.Contains(err.Error(), "belongs to another user") || strings.Contains(err.Error(), e.tokenFile) {
				t.Fatalf("err = %v", err)
			}
			noSecret(t, "error", err.Error()+out, hostlease.HostRecord{})
			if e.hits.Load() != 0 {
				t.Error("a request was sent")
			}
		})
	}
	// The file of the user Brig runs as is read.
	e := newEnroll(t, nil)
	if out, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("own file: %v\n%s", err, out)
	}
}

// --trust-env accepts the trust store and the record keeps it, as brig login
// keeps the one the person accepted.
func TestEnrollWithTrustEnvKeepsTheTrustStore(t *testing.T) {
	e := newEnroll(t, nil)
	getenv = func(k string) string {
		if k == "SSL_CERT_FILE" {
			return "/etc/ssl/corp.pem"
		}
		return ""
	}
	if out, err := e.run(e.url, "--token-file", e.tokenFile, "--trust-env"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got, _ := e.store.Load(e.url); got.Trust["SSL_CERT_FILE"] != "/etc/ssl/corp.pem" || len(got.Trust) != 1 {
		t.Errorf("trust = %v", got.Trust)
	}
}

// A laptop's record is not replaced, and no request is sent.
func TestEnrollDoesNotReplaceALaptopRecord(t *testing.T) {
	e := newEnroll(t, func(url string) []hostlease.HostRecord { return []hostlease.HostRecord{rec(url, true, "sre")} })
	_, err := e.run(e.url, "--token-file", e.tokenFile)
	if err == nil || !strings.Contains(err.Error(), "by brig login") || !strings.Contains(err.Error(), "brig host status") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := e.store.Load(e.url); got.Managed || e.hits.Load() != 0 {
		t.Errorf("record = %+v, hits = %d", got, e.hits.Load())
	}
}

// The marker brig login leaves when the deployment revoked a host it had no
// record of is not replaced either, and is not called a policy's record.
func TestEnrollDoesNotReplaceARevocationMarker(t *testing.T) {
	e := newEnroll(t, func(url string) []hostlease.HostRecord {
		return []hostlease.HostRecord{{Deployment: url, Revoked: true, RevokedAt: time.Now()}}
	})
	_, err := e.run(e.url, "--token-file", e.tokenFile)
	if err == nil || !strings.Contains(err.Error(), "revoked this host") || strings.Contains(err.Error(), "policy") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := e.store.Load(e.url); !got.Revoked || e.hits.Load() != 0 {
		t.Errorf("record = %+v, hits = %d", got, e.hits.Load())
	}
}

// A managed host enrolls again over its own record with a new signing key of
// its own. The deployment's key is pinned: another one keeps the record.
func TestEnrollAgainOverAManagedRecord(t *testing.T) {
	e := newEnroll(t, nil)
	if _, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatal(err)
	}
	first, _ := e.store.Load(e.url)
	if _, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("same key: %v", err)
	}
	second, _ := e.store.Load(e.url)
	if second.ReportingKeyID == first.ReportingKeyID || !second.Managed {
		t.Errorf("re-enrollment kept the host's old signing key: %+v", second)
	}
	e.key = compsigtest.GenerateKey(t)
	_, err := e.run(e.url, "--token-file", e.tokenFile)
	if err == nil || !strings.Contains(err.Error(), "enrolled this host, but its signing key is not the one") || !strings.Contains(err.Error(), "token is spent") {
		t.Fatalf("another key: err = %v", err)
	}
	if got, _ := e.store.Load(e.url); got.SigningKeyID != second.SigningKeyID || got.ReportingKeyID != second.ReportingKeyID {
		t.Error("the record pinned to the old key was replaced")
	}
}

// A record brig login saved while the request was out is not replaced: the
// save refuses it, and the refusal says what the check before the request
// says, and that the token is spent.
func TestEnrollKeepsALaptopRecordSavedDuringTheRequest(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		held       func(url string) hostlease.HostRecord
	}{
		{"a laptop's record", "by brig login", func(url string) hostlease.HostRecord { return rec(url, true, "sre") }},
		{"a revocation marker", "revoked this host when brig login", func(url string) hostlease.HostRecord {
			return hostlease.HostRecord{Deployment: url, Revoked: true, RevokedAt: time.Now()}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnroll(t, nil)
			held := tc.held(e.url)
			e.onRequest = func() {
				if err := e.store.Save(held); err != nil {
					t.Error(err)
				}
			}
			out, err := e.run(e.url, "--token-file", e.tokenFile)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "token is spent") || strings.Contains(err.Error(), "sent nothing") {
				t.Fatalf("err = %v", err)
			}
			noSecret(t, "error", err.Error()+out, hostlease.HostRecord{})
			if got, _ := e.store.Load(e.url); got.Managed || got.HostKey != held.HostKey || e.hits.Load() != 1 {
				t.Errorf("record = %+v, hits = %d", got, e.hits.Load())
			}
		})
	}
}

// brig logout leaves the stop marker, and the reporting notice may have been
// shown. An enrollment after it clears both, as brig login does, so brig host
// status does not show the new host as stopped.
func TestEnrollAfterLogoutClearsTheStopMarker(t *testing.T) {
	e := newEnroll(t, nil)
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(ls.Dir())
	// What brig logout leaves for the deployment: the record gone, the
	// marker written. The notice was shown before it.
	if err := hostlease.WriteStopMarker(dir, e.url, "logged out", now()); err != nil {
		t.Fatal(err)
	}
	if err := hostlease.MarkAnnounced(dir, e.url, now()); err != nil {
		t.Fatal(err)
	}
	if out, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status", e.url}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Agent stopped") || strings.Contains(out.String(), "logged out") || !strings.Contains(out.String(), "managed") {
		t.Errorf("status after enroll:\n%s", out.String())
	}
	if _, stopped := hostlease.ReadStopMarker(dir, e.url); stopped {
		t.Error("the stop marker survived the enrollment")
	}
	if hostlease.Announced(dir, e.url) {
		t.Error("the announced state survived the enrollment")
	}
}

// keepManagedLease keeps a managed lease for the deployment, as brig host serve
// under an earlier enrollment does, and returns the lease store.
func keepManagedLease(t *testing.T, deployment string) *hostlease.LeaseStore {
	t.Helper()
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	l := hostlease.ManagedLease{Signed: hostlease.Signed{Statement: []byte("s"), Signature: []byte("g"), KeyID: "k"}}
	if err := ls.AcceptManaged(deployment, l); err != nil {
		t.Fatal(err)
	}
	return ls
}

// managedLeaseFiles is the kept managed leases in ls, of any deployment.
func managedLeaseFiles(t *testing.T, ls *hostlease.LeaseStore) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(ls.Dir(), "managed-lease-*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// A managed lease names the connector and the machine, not the enrollment, so
// one kept before a new enrollment would still open the gate of brig host
// serve. The enrollment deletes it, and leaves another deployment's.
func TestEnrollForgetsTheKeptManagedLease(t *testing.T) {
	e := newEnroll(t, nil)
	keepManagedLease(t, "https://other.example")
	ls := keepManagedLease(t, e.url)
	if n := len(managedLeaseFiles(t, ls)); n != 2 {
		t.Fatalf("%d managed leases are kept before the enrollment, want 2", n)
	}
	if out, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	left := managedLeaseFiles(t, ls)
	if len(left) != 1 {
		t.Fatalf("managed leases after the enrollment: %v, want the other deployment's alone", left)
	}
	if b, err := os.ReadFile(left[0]); err != nil || !strings.Contains(string(b), "https://other.example") {
		t.Errorf("the lease left is not the other deployment's: %s (%v)", b, err)
	}
}

// A brig host serve still running when the host enrolls again holds the old
// record and lease in memory, and can write that lease back. The enrollment
// stops it before it deletes the lease, with a marker that lets systemd start
// the next one, and clears the marker.
func TestEnrollStopsARunningServeBeforeItForgetsTheLease(t *testing.T) {
	e := newEnroll(t, nil)
	if _, err := e.run(e.url, "--token-file", e.tokenFile); err != nil {
		t.Fatal(err)
	}
	ls := keepManagedLease(t, e.url)
	dir := filepath.Dir(ls.Dir())
	unlock, ok, err := hostlease.TryLock(dir, e.url)
	if err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	// The agent stands for itself: it exits when it sees the stop marker, and
	// a renewal that was out by then writes the old lease back.
	type seen struct {
		reason string
		err    error
	}
	saw := make(chan seen, 1)
	go func() {
		defer unlock()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if reason, stopped := hostlease.ReadStopMarker(dir, e.url); stopped {
				time.Sleep(50 * time.Millisecond)
				l := hostlease.ManagedLease{Signed: hostlease.Signed{Statement: []byte("old"), Signature: []byte("g"), KeyID: "k"}}
				saw <- seen{reason, ls.AcceptManaged(e.url, l)}
				return
			}
		}
		saw <- seen{}
	}()
	out, err := e.run(e.url, "--token-file", e.tokenFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	switch s := <-saw; {
	case s.reason == "":
		t.Fatal("the enrollment did not tell the running agent to stop")
	case s.err != nil:
		t.Fatal(s.err)
	case !hostlease.RestartOnly(s.reason):
		t.Errorf("the marker says %q, on which brig host serve exits 78 and stays down", s.reason)
	}
	if left := managedLeaseFiles(t, ls); len(left) != 0 {
		t.Errorf("the lease the old agent wrote back is kept: %v", left)
	}
	if _, stopped := hostlease.ReadStopMarker(dir, e.url); stopped {
		t.Error("the enrollment left the stop marker in place")
	}
	if strings.Contains(out, "Restart it") {
		t.Errorf("the agent stopped, and the enrollment asks for a restart:\n%s", out)
	}
}

// markerProbe is the output of an enrollment. It keeps the stop marker that
// stands as the line that holds on is written.
type markerProbe struct {
	bytes.Buffer
	on, dir, url string
	reason       string
}

func (p *markerProbe) Write(b []byte) (int, error) {
	if strings.Contains(string(b), p.on) {
		p.reason, _ = hostlease.ReadStopMarker(p.dir, p.url)
	}
	return p.Buffer.Write(b)
}

// With no brig host serve running, the stop marker still stands while the
// enrollment deletes the kept lease, so one that starts meanwhile exits, to be
// started again, and does not load that lease. The marker is gone after.
func TestEnrollKeepsAServeFromStartingBeforeItForgetsTheLease(t *testing.T) {
	e := newEnroll(t, nil)
	ls := keepManagedLease(t, e.url)
	files := managedLeaseFiles(t, ls)
	if len(files) != 1 {
		t.Fatalf("managed leases = %v", files)
	}
	// The delete fails on a directory that is not empty, and its line is
	// written as the lease would go.
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(files[0], "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(ls.Dir())
	out := &markerProbe{on: "Could not delete the kept managed lease", dir: dir, url: e.url}
	if err := hostCmd(out, []string{"enroll", e.url, "--token-file", e.tokenFile}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out.reason != hostlease.StopManagedEnrolledAgain {
		t.Errorf("the marker said %q as the lease was deleted, want %q\n%s", out.reason, hostlease.StopManagedEnrolledAgain, out)
	}
	if reason, stopped := hostlease.ReadStopMarker(dir, e.url); stopped {
		t.Errorf("the enrollment left the stop marker in place: %q", reason)
	}
}

// A signal that comes while the enrollment waits for a running agent does not
// end it before the stop marker is cleared: a marker left behind would end each
// brig host serve that systemd starts. Without the hold, the signal ends this
// test binary.
func TestEnrollInterruptedWhileItWaitsClearsTheStopMarker(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			e := newEnroll(t, nil)
			ls := keepManagedLease(t, e.url)
			dir := filepath.Dir(ls.Dir())
			unlock, ok, err := hostlease.TryLock(dir, e.url)
			if err != nil || !ok {
				t.Fatalf("TryLock = %v, %v", ok, err)
			}
			sent := make(chan error, 1)
			go func() {
				defer unlock()
				for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
					if _, stopped := hostlease.ReadStopMarker(dir, e.url); stopped {
						sent <- syscall.Kill(os.Getpid(), sig)
						// Time for the signal to arrive before the wait ends.
						time.Sleep(50 * time.Millisecond)
						return
					}
				}
				sent <- errors.New("no stop marker was written")
			}()
			out, err := e.run(e.url, "--token-file", e.tokenFile)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			if _, stopped := hostlease.ReadStopMarker(dir, e.url); stopped {
				t.Error("the enrollment left the stop marker in place")
			}
			if left := managedLeaseFiles(t, ls); len(left) != 0 {
				t.Errorf("the kept lease is still there: %v", left)
			}
		})
	}
}

// An agent that does not stop in time does not fail the enrollment, whose
// token is spent: one line says to restart it.
func TestEnrollSaysWhenARunningServeDoesNotStop(t *testing.T) {
	e := newEnroll(t, nil)
	old := agentRestartWait
	agentRestartWait = 100 * time.Millisecond
	t.Cleanup(func() { agentRestartWait = old })
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(ls.Dir())
	unlock, ok, err := hostlease.TryLock(dir, e.url)
	if err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	defer unlock()
	out, err := e.run(e.url, "--token-file", e.tokenFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(out, "The running brig host serve for "+e.url+" has not stopped yet. Restart it"); n != 1 {
		t.Errorf("%d lines say to restart the agent, want 1:\n%s", n, out)
	}
	if _, stopped := hostlease.ReadStopMarker(dir, e.url); stopped {
		t.Error("the enrollment left the stop marker in place")
	}
}

// A kept managed lease that cannot be deleted is one line, and the enrollment,
// whose token is spent, still stands.
func TestEnrollSaysWhenItCannotForgetTheManagedLease(t *testing.T) {
	e := newEnroll(t, nil)
	ls := keepManagedLease(t, e.url)
	files := managedLeaseFiles(t, ls)
	if len(files) != 1 {
		t.Fatalf("managed leases = %v", files)
	}
	// A directory that is not empty cannot be removed as a file.
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(files[0], "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := e.run(e.url, "--token-file", e.tokenFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(out, "Could not delete the kept managed lease for "+e.url+": "); n != 1 {
		t.Errorf("%d lines say that the lease could not be deleted, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "is enrolled with "+e.url) {
		t.Errorf("out = %q", out)
	}
}

// unwritableStore reads as the store it wraps and cannot be written.
type unwritableStore struct{ hostlease.Store }

func (unwritableStore) Probe() error { return errors.New("the collection is read-only") }

// hangingStore reads as the store it wraps, and its write waits until release
// is closed, as a write waits on an unlock prompt nobody answers.
type hangingStore struct {
	hostlease.Store
	release chan struct{}
}

func (h hangingStore) Probe() error { <-h.release; return nil }

// The keyring is proved writable before the request. A store that reads but
// cannot be written, or whose write hangs, sends nothing and keeps the token
// unspent, and the hang is cut off with a message that names the unlock prompt.
func TestEnrollProvesTheKeyringWritableBeforeTheRequest(t *testing.T) {
	t.Run("cannot write", func(t *testing.T) {
		e := newEnroll(t, nil)
		openStore = func() (hostlease.Store, error) { return unwritableStore{e.store}, nil }
		_, err := e.run(e.url, "--token-file", e.tokenFile)
		if err == nil || !strings.Contains(err.Error(), "cannot write to the secret store") || !strings.Contains(err.Error(), "read-only") || !strings.Contains(err.Error(), "token is not spent") {
			t.Fatalf("err = %v", err)
		}
		if e.hits.Load() != 0 {
			t.Error("a request was sent")
		}
	})
	t.Run("a write that hangs", func(t *testing.T) {
		e := newEnroll(t, nil)
		h := hangingStore{e.store, make(chan struct{})}
		defer close(h.release)
		openStore = func() (hostlease.Store, error) { return h, nil }
		old := probeWait
		probeWait = 50 * time.Millisecond
		t.Cleanup(func() { probeWait = old })
		start := time.Now()
		_, err := e.run(e.url, "--token-file", e.tokenFile)
		if err == nil || !strings.Contains(err.Error(), "unlock prompt") || !strings.Contains(err.Error(), "token is not spent") {
			t.Fatalf("err = %v", err)
		}
		if waited := time.Since(start); waited > 5*time.Second {
			t.Errorf("waited %s for a write that hangs", waited)
		}
		if e.hits.Load() != 0 {
			t.Error("a request was sent")
		}
	})
	t.Run("a read that hangs", func(t *testing.T) {
		e := newEnroll(t, nil)
		h := hangingReadStore{e.store, make(chan struct{})}
		defer close(h.release)
		openStore = func() (hostlease.Store, error) { return h, nil }
		old := probeWait
		probeWait = 50 * time.Millisecond
		t.Cleanup(func() { probeWait = old })
		_, err := e.run(e.url, "--token-file", e.tokenFile)
		if err == nil || !strings.Contains(err.Error(), "unlock prompt") || !strings.Contains(err.Error(), "token is not spent") {
			t.Fatalf("err = %v", err)
		}
		if e.hits.Load() != 0 {
			t.Error("a request was sent")
		}
	})
	if probeWait != 30*time.Second {
		t.Errorf("probeWait = %s, want 30s", probeWait)
	}
}

// hangingReadStore is a keyring whose read waits on an unlock prompt.
type hangingReadStore struct {
	hostlease.Store
	release chan struct{}
}

func (s hangingReadStore) Load(string) (hostlease.HostRecord, error) {
	<-s.release
	return hostlease.HostRecord{}, hostlease.ErrNotFound
}

// brig host refuses a token wherever it stands, also where the argument would
// be taken for a command and named in the error.
func TestHostRefusesATokenBeforeTheCommand(t *testing.T) {
	const token = "crenr_0123456789"
	for _, args := range [][]string{
		{"--token-file=" + token, "enroll", "https://deploy.example.com"},
		{token},
		{"status", token},
	} {
		var out bytes.Buffer
		err := hostCmd(&out, args)
		if err == nil || !strings.Contains(err.Error(), "did not print it") || strings.Contains(err.Error()+out.String(), token) {
			t.Errorf("brig host %d args: err = %v, out = %q", len(args), err, out.String())
		}
		if code := cli.ExitCode(err); code != 2 {
			t.Errorf("brig host %d args: exit %d, want 2: only serve exits 78", len(args), code)
		}
	}
}

type failingStore struct{ hostlease.Store }

func (failingStore) Save(hostlease.HostRecord) error { return errors.New("keychain locked") }

// A save that fails after the deployment enrolled the host says so, and that
// the token is spent.
func TestEnrollSaysWhenTheRecordCannotBeKept(t *testing.T) {
	e := newEnroll(t, nil)
	openStore = func() (hostlease.Store, error) { return failingStore{e.store}, nil }
	_, err := e.run(e.url, "--token-file", e.tokenFile)
	if err == nil || !strings.Contains(err.Error(), "enrolled this host, but Brig could not keep the host record: keychain locked") || !strings.Contains(err.Error(), "new one") {
		t.Fatalf("err = %v", err)
	}
}

// A headless server with no keyring is refused before the token is spent, and
// the refusal names the keyring it needs and what is missing.
func TestEnrollWithNoKeyringNamesWhatIsMissing(t *testing.T) {
	e := newEnroll(t, nil)
	openStore = func() (hostlease.Store, error) {
		return nil, fmt.Errorf("%w: no D-Bus session bus to reach a keyring on", hostlease.ErrNoKeychain)
	}
	out, err := e.run(e.url, "--token-file", e.tokenFile)
	if err == nil {
		t.Fatal("enrolled with no keyring")
	}
	for _, w := range []string{"operating system's keyring", "Secret Service", "macOS", "no D-Bus session bus", "sent nothing", "token is not spent"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("err lacks %q: %v", w, err)
		}
	}
	noSecret(t, "error", err.Error()+out, hostlease.HostRecord{})
	if e.hits.Load() != 0 {
		t.Error("a request was sent")
	}
}

// A chosen store that does not open is refused with its own error, which names
// the setting, and not as a missing keyring.
func TestEnrollWithAFailingChosenStoreNamesTheSetting(t *testing.T) {
	e := newEnroll(t, nil)
	openStore = func() (hostlease.Store, error) {
		return nil, &secret.SettingError{Err: errors.New("BRIG_SECRET_STORE=gcp-secret-manager needs BRIG_SECRET_STORE_PREFIX")}
	}
	_, err := e.run(e.url, "--token-file", e.tokenFile)
	if err == nil || !strings.Contains(err.Error(), "needs BRIG_SECRET_STORE_PREFIX") || !strings.Contains(err.Error(), "token is not spent") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "keyring") {
		t.Errorf("err blames the keyring: %v", err)
	}
	if e.hits.Load() != 0 {
		t.Error("a request was sent")
	}
}

// host_revoked with no reason marks a managed record; contained marks nothing
// and says what it means. With no record nothing is marked.
func TestEnrollRevokedAndContained(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		held, marked     bool
	}{
		{"revoked", `{"error":{"code":"host_revoked"}}`, "revoked this host", true, true},
		{"revoked, no record", `{"error":{"code":"host_revoked"}}`, "revoked this host", false, false},
		{"contained", `{"error":{"code":"host_revoked","reason":"contained"}}`, "can release it", true, false},
		{"key off", `{"error":{"code":"host_revoked","reason":"key_off"}}`, "reinstate it", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnroll(t, func(url string) []hostlease.HostRecord {
				if tc.held {
					return []hostlease.HostRecord{managedRec(url)}
				}
				return nil
			})
			e.status, e.body = 403, tc.body
			if _, err := e.run(e.url, "--token-file", e.tokenFile); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v", err)
			}
			got, err := e.store.Load(e.url)
			if got.Revoked != tc.marked || (!tc.held && !errors.Is(err, hostlease.ErrNotFound)) {
				t.Errorf("record = %+v, %v", got, err)
			}
		})
	}
}

// Status shows a managed record, marked so; every other verb refuses it.
func TestVerbsAndAManagedRecord(t *testing.T) {
	def := canon(t, signedIn)
	setup(t, false, managedRec(def))
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Kind:             managed", "Environment:      prod", "Team:             sre", "Containment:      accepted"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("status lacks %q:\n%s", w, out.String())
		}
	}
	out.Reset()
	if err := hostCmd(&out, []string{"status", "--json"}); err != nil || !strings.Contains(out.String(), `"managed": true`) || !strings.Contains(out.String(), `"environment": "prod"`) || strings.Contains(out.String(), "report_only") {
		t.Errorf("status --json: %v\n%s", err, out.String())
	}
	for _, args := range [][]string{{"env"}, {"verify"}, {"introspection", "status"}, {"introspection", "enable"}} {
		out.Reset()
		err := hostCmd(&out, args)
		if err == nil || !strings.Contains(err.Error(), "managed host's") || strings.Contains(out.String(), secretKey) {
			t.Errorf("%v: err = %v, out = %q", args, err, out.String())
		}
	}
	if _, err := openRelaxHost(""); err == nil || !strings.Contains(err.Error(), "managed host's") {
		t.Errorf("policy relax: err = %v", err)
	}
}
