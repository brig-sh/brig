package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/mcpproxy"
	"github.com/brig-sh/brig/internal/secret"
)

const (
	// sourceTokenValue is the token the stub helper prints.
	sourceTokenValue = "source-token-value"
	// sourcePath is the path of the source URL in these tests.
	sourcePath = "/source/mcp"
)

// stubHelper writes a shell script that prints body and exits with code,
// and returns its path.
func stubHelper(t *testing.T, body string, code int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "brig")
	script := "#!/bin/sh\n" + body + "\nexit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// tokenHelper is a stub helper that prints sourceTokenValue for an hour.
func tokenHelper(t *testing.T) string {
	return stubHelper(t, `echo '{"token":"`+sourceTokenValue+`","expiresIn":3600}'`, 0)
}

// markingHelper is a stub helper that creates its own marker file, then
// prints sourceTokenValue for an hour. It returns the helper and the marker.
func markingHelper(t *testing.T) (helper, marker string) {
	t.Helper()
	marker = filepath.Join(t.TempDir(), "ran")
	helper = stubHelper(t, `: > '`+marker+`'
echo '{"token":"`+sourceTokenValue+`","expiresIn":3600}'`, 0)
	return helper, marker
}

// helperAt is a helper lookup that finds path and holds it to the
// broker's checks, for a broker whose own executable has no brig beside it.
func helperAt(path string) func() (string, error) {
	return func() (string, error) {
		if err := checkHelper(path, os.Getuid()); err != nil {
			return "", err
		}
		return path, nil
	}
}

// sourceRig is an MCP rig whose broker runs helper as its credential helper.
func sourceRig(t *testing.T, helper string) *mcpRig {
	t.Helper()
	return newMCPRigHelper(t, nil, helperAt(helper))
}

// nofirePreset is the nofire preset server as a policy writes it with no
// credential, with a source the build supplied.
func nofirePreset() injector.MCPServer {
	return injector.MCPServer{Policy: "nofire",
		Server: v1alpha1.MCPServer{Name: "nofire", Preset: v1alpha1.MCPPresetNofire,
			Tools: &v1alpha1.MCPTools{Allow: []string{"search"}}},
		Source: &injector.MCPSource{URL: "https://nofire.example.com" + sourcePath,
			Args: []string{"https://app.nofire.ai"}},
	}
}

func notExist(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	return errors.Is(err, fs.ErrNotExist)
}

func (r *mcpRig) tryAddMCP(id string, servers ...injector.MCPServer) error {
	_, err := r.client.AddMCP(injector.MCPSandbox{ID: id, Profile: "claude-code", Servers: servers,
		BrigInternal: internalA})
	return err
}

// The supplied token goes to a preset server alone: a server whose url the
// policy wrote, and a preset brig does not ship, are refused.
func TestAddMCPSourceOnlyForPreset(t *testing.T) {
	rig := sourceRig(t, tokenHelper(t))
	source := nofirePreset().Source

	handWritten := nofireMCP()
	handWritten.Server.URL = "https://mcp.nofire.ai/mcp"
	handWritten.Source = source
	otherPreset := nofirePreset()
	otherPreset.Server.Preset = "github"
	for name, sv := range map[string]injector.MCPServer{"hand-written url": handWritten, "other preset": otherPreset} {
		if got := refusedStatus(rig.tryAddMCP("brig-a", sv)); got != http.StatusBadRequest {
			t.Errorf("%s with a source: status %d, want 400", name, got)
		}
	}
	if n := len(rig.upstream()); n != 0 {
		t.Errorf("the upstream saw %d requests, want 0", n)
	}

	added := rig.addMCP(t, "brig-a", internalA, nofirePreset())
	c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t, "brig-a"), rpcCallSearch); err != nil ||
		got != http.StatusOK {
		t.Fatalf("call: %d %s %v, want 200", got, body, err)
	}
	seen := rig.upstream()
	if len(seen) != 1 || seen[0].Path != sourcePath || seen[0].Header.Get("Authorization") != "Bearer "+sourceTokenValue {
		t.Errorf("upstream saw %+v, want one request to %s with the supplied token", seen, sourcePath)
	}
}

func TestAddMCPSourceChecks(t *testing.T) {
	helper, marker := markingHelper(t)
	rig := sourceRig(t, helper)
	for name, change := range map[string]func(*injector.MCPSource){
		"http url":       func(s *injector.MCPSource) { s.URL = "http://nofire.example.com/mcp" },
		"user info":      func(s *injector.MCPSource) { s.URL = "https://u:p@nofire.example.com/mcp" },
		"token in query": func(s *injector.MCPSource) { s.URL = "https://nofire.example.com/mcp?token=abc" },
		"empty url":      func(s *injector.MCPSource) { s.URL = "" },
	} {
		sv := nofirePreset()
		change(sv.Source)
		if got := refusedStatus(rig.tryAddMCP("brig-a", sv)); got != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, got)
		}
	}
	if !notExist(t, marker) {
		t.Error("a refused registration ran the helper")
	}
}

// The broker runs only a brig that no one but its own user or root could
// have written. A registration with a credential source and no such helper is
// refused, names the path and the reason, and runs nothing.
func TestAddMCPSourceRefusesAnUntrustedHelper(t *testing.T) {
	for name, tc := range map[string]struct {
		plant  func(t *testing.T, helper string)
		reason string
	}{
		"group-writable helper": {func(t *testing.T, h string) { chmod(t, h, 0o775) }, "writable by its group"},
		"other-writable helper": {func(t *testing.T, h string) { chmod(t, h, 0o757) }, "writable by other"},
		"group-writable directory": {func(t *testing.T, h string) { chmod(t, filepath.Dir(h), 0o770) },
			"writable by its group"},
		"other-writable directory": {func(t *testing.T, h string) { chmod(t, filepath.Dir(h), 0o707) },
			"writable by other"},
		"not executable": {func(t *testing.T, h string) { chmod(t, h, 0o644) }, "not executable"},
		"missing":        {func(t *testing.T, h string) { remove(t, h) }, "no such file"},
		"directory": {func(t *testing.T, h string) {
			remove(t, h)
			if err := os.Mkdir(h, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		"symlink": {func(t *testing.T, h string) {
			real := h + "-real"
			if err := os.Rename(h, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, h); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			helper, marker := markingHelper(t)
			if strings.Contains(name, "group-writable") {
				skipIfTrustedGroup(t, helper)
			}
			tc.plant(t, helper)
			rig := sourceRig(t, helper)
			err := rig.tryAddMCP("brig-a", nofirePreset())
			if got := refusedStatus(err); got != http.StatusBadRequest {
				t.Fatalf("status %d (%v), want 400", got, err)
			}
			if !strings.Contains(err.Error(), helper) || !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("refusal %q, want one that names %s and %q", err, helper, tc.reason)
			}
			if !notExist(t, marker) {
				t.Error("the refused helper ran")
			}
		})
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

// A broker with no brig beside its own executable, as in a build that
// supplies no credentials or this test binary, refuses a credential source and
// says where it looked.
func TestAddMCPSourceNoHelperBesideTheBroker(t *testing.T) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(filepath.Dir(exe), "brig")
	if _, err := findHelper(); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("findHelper = %v, want a refusal that names %s", err, want)
	}
	rig := newMCPRig(t, nil)
	err = rig.tryAddMCP("brig-a", nofirePreset())
	if got := refusedStatus(err); got != http.StatusBadRequest || !strings.Contains(err.Error(), want) {
		t.Errorf("registration = %v, want a 400 that names %s", err, want)
	}
}

// fakeStat is a FileInfo with the owner and mode a test gives it.
type fakeStat struct {
	fs.FileInfo
	mode os.FileMode
	sys  any
}

func (f fakeStat) Mode() os.FileMode { return f.mode }
func (f fakeStat) Sys() any          { return f.sys }

// skipIfTrustedGroup skips a test that makes path's directory
// group-writable to see it refused, when the directory's group is one
// trustedGroup accepts.
func skipIfTrustedGroup(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && trustedGroup(uint32(st.Gid)) {
		t.Skipf("the temporary directory's group, gid %d, may write", st.Gid)
	}
}

// A helper or directory owned by a user other than the broker's or root is
// refused, as is one that a user other than those can write. A test cannot
// create a file owned by another uid or group, so the check is called with
// the stat result it would read.
func TestHelperOwnerChecked(t *testing.T) {
	uid := os.Getuid()
	stat := func(owner, gid uint32) *syscall.Stat_t {
		st := &syscall.Stat_t{Uid: owner}
		st.Gid = gid
		return st
	}
	me, staff := uint32(uid), uint32(20)
	dir := os.ModeDir
	cases := map[string]struct {
		fi fakeStat
		ok bool
	}{
		"broker's user":                  {fakeStat{mode: 0o755, sys: stat(me, staff)}, true},
		"root":                           {fakeStat{mode: 0o755, sys: stat(0, 0)}, true},
		"another user":                   {fakeStat{mode: 0o755, sys: stat(me+1, staff)}, false},
		"group-writable":                 {fakeStat{mode: 0o775, sys: stat(me, staff)}, false},
		"group-writable, gid 0":          {fakeStat{mode: dir | 0o775, sys: stat(me, 0)}, true},
		"root, other-writable":           {fakeStat{mode: 0o757, sys: stat(0, 0)}, false},
		"root sticky dir":                {fakeStat{mode: dir | os.ModeSticky | 0o777, sys: stat(0, 0)}, true},
		"own sticky dir, other-writable": {fakeStat{mode: dir | os.ModeSticky | 0o777, sys: stat(me, 0)}, false},
		"root dir, other-writable":       {fakeStat{mode: dir | 0o777, sys: stat(0, 0)}, false},
		"no owner":                       {fakeStat{mode: 0o755}, false},
	}
	// admin, whose members are sudoers on macOS, may write; elsewhere gid 80
	// is an ordinary group.
	cases["group-writable, gid 80"] = struct {
		fi fakeStat
		ok bool
	}{fakeStat{mode: dir | 0o775, sys: stat(0, 80)}, runtime.GOOS == "darwin"}
	for name, tc := range cases {
		if err := trustedEntry(tc.fi, uid); (err == nil) != tc.ok {
			t.Errorf("%s: trustedEntry = %v, want ok %v", name, err, tc.ok)
		}
	}
}

// Every directory above the helper is checked, not only its own: one that
// another user can write lets them rename the helper's directory away and
// plant their own.
func TestHelperAncestorsChecked(t *testing.T) {
	for name, mode := range map[string]os.FileMode{
		"other-writable ancestor":        0o757,
		"sticky ancestor not root-owned": os.ModeSticky | 0o757,
	} {
		t.Run(name, func(t *testing.T) {
			top := t.TempDir()
			dir := filepath.Join(top, "a", "bin")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			helper := filepath.Join(dir, "brig")
			if err := os.WriteFile(helper, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			chmod(t, top, mode)
			t.Cleanup(func() { chmod(t, top, 0o755) })
			err := checkHelper(helper, os.Getuid())
			if err == nil || !strings.Contains(err.Error(), "writable by other") ||
				!strings.Contains(err.Error(), filepath.Base(top)) || !strings.Contains(err.Error(), "only you or root") {
				t.Errorf("checkHelper = %v, want a refusal that names %s, the reason and the fix", err, top)
			}
		})
	}
}

// On macOS an ACL can grant a write that the mode bits do not show. An allow
// entry with a write right is refused; a deny entry, such as the one on every
// home directory, is not.
func TestHelperACLChecked(t *testing.T) {
	paths := []string{"/opt/brig/bin/brig", "/opt/brig/bin", "/opt/brig", "/opt", "/"}
	listing := func(entries map[string]string) string {
		var b strings.Builder
		for _, p := range paths {
			b.WriteString("drwxr-xr-x+ 5 me  staff  160 Dec  4 12:00 " + p + "\n")
			if e, ok := entries[p]; ok {
				b.WriteString(e + "\n")
			}
		}
		return b.String()
	}
	for name, tc := range map[string]struct {
		entries map[string]string
		want    string
	}{
		"no ACL":       {nil, ""},
		"deny delete":  {map[string]string{"/opt/brig": " 0: group:everyone deny delete"}, ""},
		"allow read":   {map[string]string{"/opt/brig": " 0: group:staff allow list,search,readattr"}, ""},
		"allow write":  {map[string]string{"/opt/brig/bin/brig": " 0: group:staff allow write,append"}, "/opt/brig/bin/brig"},
		"allow add":    {map[string]string{"/opt/brig/bin": " 0: group:staff inherited allow add_file,delete_child"}, "/opt/brig/bin"},
		"ancestor":     {map[string]string{"/opt": " 0: user:other allow add_subdirectory"}, "/opt"},
		"second entry": {map[string]string{"/opt/brig": " 0: group:everyone deny delete\n 1: user:other allow chown"}, "/opt/brig"},
	} {
		got, entry := aclGrantsWrite(listing(tc.entries), paths)
		if got != tc.want {
			t.Errorf("%s: aclGrantsWrite = %q (%q), want %q", name, got, entry, tc.want)
		}
	}
	if got, _ := aclGrantsWrite(" 0: group:staff allow write\n", paths); got == "" {
		t.Error("an allow entry under no listed path was accepted")
	}
}

// The registration names no binary. A body that still names one, as a forged
// registration would, is refused by the strict decoder; the planted binary
// never runs, and the broker's own helper serves the registration that
// follows.
func TestAddMCPRegistrationCannotNameTheHelper(t *testing.T) {
	trusted, trustedRan := markingHelper(t)
	planted, plantedRan := markingHelper(t)
	rig := sourceRig(t, trusted)

	blob, err := json.Marshal(injector.MCPSandbox{ID: "brig-a", Profile: "claude-code",
		Servers: []injector.MCPServer{nofirePreset()}, BrigInternal: internalA})
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(blob, &body); err != nil {
		t.Fatal(err)
	}
	body["servers"].([]any)[0].(map[string]any)["source"].(map[string]any)["helper"] = planted
	if blob, err = json.Marshal(body); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", rig.client.Socket)
	}}}
	resp, err := client.Post("http://broker/mcp/sandboxes", "application/json", bytes.NewReader(blob))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a registration that names a helper got %d, want 400", resp.StatusCode)
	}

	added := rig.addMCP(t, "brig-a", internalA, nofirePreset())
	c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t, "brig-a"), rpcCallSearch); err != nil ||
		got != http.StatusOK {
		t.Fatalf("call: %d %s %v, want 200", got, body, err)
	}
	if !notExist(t, plantedRan) {
		t.Error("the broker ran the helper a registration named")
	}
	if notExist(t, trustedRan) {
		t.Error("the broker did not run its own helper")
	}
}

// The supplied token goes to the preset server's source URL alone. A second
// server of the same sandbox gets its own secret and never the token.
func TestAddMCPSourceNotSentToOtherServer(t *testing.T) {
	rig := sourceRig(t, tokenHelper(t))
	other := nofireMCP()
	other.Server.Name = "other"
	added := rig.addMCP(t, "brig-a", internalA, nofirePreset(), other)
	c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
	tok := rig.mcpToken(t, "brig-a")
	for _, name := range []string{"other", "nofire", "other"} {
		if got, body, err := rpc(c, "/brig-a/mcp/"+name, tok, rpcCallSearch); err != nil || got != http.StatusOK {
			t.Fatalf("call %s: %d %s %v, want 200", name, got, body, err)
		}
	}
	seen := rig.upstream()
	if len(seen) != 3 {
		t.Fatalf("the upstream saw %d requests, want 3", len(seen))
	}
	for i, req := range seen {
		auth := req.Header.Get("Authorization")
		want := "Bearer " + mcpSecretValue
		if i == 1 {
			want = "Bearer " + sourceTokenValue
			if req.Path != sourcePath {
				t.Errorf("the nofire call went to %s, want %s", req.Path, sourcePath)
			}
		}
		if auth != want {
			t.Errorf("request %d to %s: Authorization %q, want %q", i, req.Path, auth, want)
		}
		if i != 1 && strings.Contains(auth+req.Body, sourceTokenValue) {
			t.Errorf("request %d to %s carries the supplied token", i, req.Path)
		}
	}
}

// A registration of the same servers with another source is not a new
// registration: the source is replaced in place, the running agent's MCP
// token stays valid, and the next call uses the new source.
func TestAddMCPSourceChangeReplacesTheSourceInPlace(t *testing.T) {
	rig := sourceRig(t, tokenHelper(t))
	added := rig.addMCP(t, "brig-a", internalA, nofirePreset())
	c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
	tok := rig.mcpToken(t, "brig-a")
	changed := nofirePreset()
	changed.Source.URL = "https://nofire.example.com/other/mcp"
	changed.Source.Args = []string{"https://other.nofire.ai"}
	if err := rig.tryAddMCP("brig-a", changed); err != nil {
		t.Fatalf("other source: %v, want 200", err)
	}
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", tok, rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("call with the token minted before: %d %s %v, want 200", got, body, err)
	}
	if seen := rig.upstream(); len(seen) != 1 || seen[0].Path != "/other/mcp" {
		t.Errorf("the upstream saw %+v, want one call to the new source /other/mcp", seen)
	}
}

// brigd registers the servers of a running sandbox again with no source,
// since its Load has no build hook. That keeps the stored source and the
// tokens minted under it.
func TestAddMCPWithoutSourceKeepsTheStoredOne(t *testing.T) {
	rig := sourceRig(t, tokenHelper(t))
	added := rig.addMCP(t, "brig-a", internalA, nofirePreset())
	c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
	tok := rig.mcpToken(t, "brig-a")
	bare := nofirePreset()
	bare.Source = nil
	if err := rig.tryAddMCP("brig-a", bare); err != nil {
		t.Fatalf("the same servers with no source: %v, want 200", err)
	}
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", tok, rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("call with the token minted before: %d %s %v, want 200", got, body, err)
	}
	seen := rig.upstream()
	if len(seen) != 1 || seen[0].Path != sourcePath || seen[0].Header.Get("Authorization") != "Bearer "+sourceTokenValue {
		t.Errorf("the upstream saw %+v, want one call to %s with the supplied token", seen, sourcePath)
	}
}

// suppliedAt is sv as brig registers a server of a supplied set that signs in
// at deployment: marked as the set's.
func suppliedAt(sv injector.MCPServer, deployment string) injector.MCPServer {
	sv.Supplied = &injector.MCPSupplied{Deployment: deployment}
	return sv
}

// unserved is sv as brig registers it while the deployment that names its
// address does not answer: with no source.
func unserved(sv injector.MCPServer) injector.MCPServer {
	sv.Source = nil
	return sv
}

// In an outage brig registers a server of a supplied set, such as a host
// lease's, with no credential source, so that the broker keeps the one it
// holds. The source it holds can be another's for the same server: the
// person's own nofire server at the deployment brig login uses, registered
// before the lease named the preset, or the lease's from a deployment the
// host was enrolled with before. The broker does not keep either for the
// lease's server. It refuses the registration with 409 and the mcp-source
// refusal, and holds what it held. brig answers that by removing the
// registration, and from then on a call with the token of the agent already
// running is refused and reaches no upstream: the lease's server is not
// answered with a credential of another deployment.
func TestAddMCPSuppliedDoesNotKeepAnothersSource(t *testing.T) {
	const lease, other = "https://lease.example", "https://other.example"
	for name, held := range map[string]injector.MCPServer{
		"the person's own server":                 nofirePreset(),
		"the lease's from another deployment":     suppliedAt(nofirePreset(), other),
		"a supplied set that names no deployment": suppliedAt(nofirePreset(), ""),
	} {
		t.Run(name, func(t *testing.T) {
			rig := sourceRig(t, tokenHelper(t))
			added := rig.addMCP(t, "brig-a", internalA, held)
			c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
			tok := rig.mcpToken(t, "brig-a")
			if got, body, err := rpc(c, "/brig-a/mcp/nofire", tok, rpcCallSearch); err != nil || got != http.StatusOK {
				t.Fatalf("the call before the outage: %d %s %v, want 200: the fixture is wrong", got, body, err)
			}
			before := len(rig.upstream())

			err := rig.tryAddMCP("brig-a", unserved(suppliedAt(nofirePreset(), lease)))
			var ref *injector.RefusedError
			if !errors.As(err, &ref) || ref.Status != http.StatusConflict || ref.Kind != injector.RefusalMCPSource {
				t.Errorf("the lease's server with no source, over a source of %s: %v, want a 409 with the %s refusal",
					name, err, injector.RefusalMCPSource)
			} else if !strings.Contains(ref.Message, "mcp nofire: the registration names it a server of a supplied policy "+
				"that signs in at \""+lease+"\" and carries no credential source") {
				t.Errorf("the refusal is %q, want it to name the server and the deployment", ref.Message)
			}
			// Refused, so nothing of the registration changed: the source held
			// is the one registered, under what it was registered as.
			sv := rig.mcpServersOf(t, "brig-a").servers["nofire"]
			if src := sv.source.Load(); src == nil || src.URL != held.Source.URL || !slices.Equal(src.Args, held.Source.Args) {
				t.Errorf("the source held is %+v, want %+v unchanged", src, held.Source)
			}
			if by := sv.supplied.Load(); (by == nil) != (held.Supplied == nil) || (by != nil && *by != *held.Supplied) {
				t.Errorf("the source is held as %+v, want %+v unchanged", by, held.Supplied)
			}

			// What brig does with a refusal, and only with one: a registration
			// the broker took is kept, and the agent goes on calling.
			if err != nil {
				if got, err := rig.client.RemoveService(mcpKind, "brig-a"); err != nil || !got.Removed {
					t.Fatalf("the removal of the registration: %+v, %v", got, err)
				}
			}
			if got, _, err := rpc(c, "/brig-a/mcp/nofire", tok, rpcCallSearch); err == nil && got == http.StatusOK {
				t.Errorf("a call with the token minted before was answered %d, with a source that is not the lease's", got)
			}
			if seen := rig.upstream(); len(seen) != before {
				t.Errorf("the upstream saw %d more requests with the source that is not the lease's: %+v",
					len(seen)-before, seen[before:])
			}
			// And with nothing held, the lease's server with no source is the
			// first registration of a server with no credential: refused.
			if err != nil {
				if got := refusedStatus(rig.tryAddMCP("brig-a", unserved(suppliedAt(nofirePreset(), lease)))); got != http.StatusBadRequest {
					t.Errorf("the lease's server with no source and nothing held: status %d, want 400", got)
				}
			}
		})
	}
}

// The source of the lease's own is kept through the outage, as before: the
// same servers, registered as the same set's at the same deployment, with no
// source. The token minted before stays valid and the next call uses the
// source held. When the deployment answers again, the registration with a
// source takes its place, and that one marks the source as the lease's
// whatever was held before.
func TestAddMCPSuppliedKeepsItsOwnSource(t *testing.T) {
	const lease = "https://lease.example"
	rig := sourceRig(t, tokenHelper(t))
	added := rig.addMCP(t, "brig-a", internalA, suppliedAt(nofirePreset(), lease))
	c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))
	tok := rig.mcpToken(t, "brig-a")
	if err := rig.tryAddMCP("brig-a", unserved(suppliedAt(nofirePreset(), lease))); err != nil {
		t.Fatalf("the lease's server with no source, over the lease's own: %v, want 200", err)
	}
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", tok, rpcCallSearch); err != nil || got != http.StatusOK {
		t.Fatalf("call with the token minted before: %d %s %v, want 200", got, body, err)
	}
	seen := rig.upstream()
	if len(seen) != 1 || seen[0].Path != sourcePath || seen[0].Header.Get("Authorization") != "Bearer "+sourceTokenValue {
		t.Errorf("the upstream saw %+v, want one call to %s with the supplied token", seen, sourcePath)
	}

	// The person's own source for the same server is held, and the lease's
	// arrives with its source: replaced in place, and held as the lease's.
	rig = sourceRig(t, tokenHelper(t))
	rig.addMCP(t, "brig-a", internalA, nofirePreset())
	changed := suppliedAt(nofirePreset(), lease)
	changed.Source.URL = "https://nofire.example.com/lease/mcp"
	changed.Source.Args = []string{lease}
	if err := rig.tryAddMCP("brig-a", changed); err != nil {
		t.Fatalf("the lease's server with its source, over the person's own: %v, want 200", err)
	}
	sv := rig.mcpServersOf(t, "brig-a").servers["nofire"]
	if src, by := sv.source.Load(), sv.supplied.Load(); src == nil || src.URL != changed.Source.URL || by == nil || by.Deployment != lease {
		t.Errorf("the broker holds the source %+v as %+v, want the lease's, marked as the lease's", src, by)
	}
	if err := rig.tryAddMCP("brig-a", unserved(suppliedAt(nofirePreset(), lease))); err != nil {
		t.Errorf("the lease's server with no source, after its own was registered: %v, want 200", err)
	}
}

// A registration that names no supplied set keeps the source held, as it
// always did: brigd registers that way, and it has no lease to name. That
// holds over a source the lease registered too.
func TestAddMCPUnmarkedRegistrationKeepsTheSourceHeld(t *testing.T) {
	rig := sourceRig(t, tokenHelper(t))
	rig.addMCP(t, "brig-a", internalA, suppliedAt(nofirePreset(), "https://lease.example"))
	if err := rig.tryAddMCP("brig-a", unserved(nofirePreset())); err != nil {
		t.Fatalf("the same servers with no source and no set named: %v, want 200", err)
	}
	sv := rig.mcpServersOf(t, "brig-a").servers["nofire"]
	if src, by := sv.source.Load(), sv.supplied.Load(); src == nil || by == nil || by.Deployment != "https://lease.example" {
		t.Errorf("the broker holds the source %+v as %+v, want the lease's left as it was", src, by)
	}
}

// A change of the servers themselves is still a conflict, with or without a
// source.
func TestAddMCPServerChangeStillConflicts(t *testing.T) {
	rig := sourceRig(t, tokenHelper(t))
	rig.addMCP(t, "brig-a", internalA, nofirePreset())
	for name, change := range map[string]func(*injector.MCPServer){
		"tools":            func(sv *injector.MCPServer) { sv.Server.Tools.Allow = []string{"search", "delete"} },
		"tools, no source": func(sv *injector.MCPServer) { sv.Server.Tools.Allow = []string{"delete"}; sv.Source = nil },
	} {
		sv := nofirePreset()
		change(&sv)
		if got := refusedStatus(rig.tryAddMCP("brig-a", sv)); got != http.StatusConflict {
			t.Errorf("%s: status %d, want 409", name, got)
		}
	}
}

// A first registration of a preset server with neither a credential nor a
// source is refused: every call to it would fail.
func TestAddMCPPresetNeedsACredentialOrASource(t *testing.T) {
	rig := sourceRig(t, tokenHelper(t))
	bare := nofirePreset()
	bare.Source = nil
	err := rig.tryAddMCP("brig-a", bare)
	if got := refusedStatus(err); got != http.StatusBadRequest || !strings.Contains(err.Error(), "no credential") {
		t.Errorf("preset with no credential and no source = %v, want a 400 that says so", err)
	}
}

// A broker started as a node daemon runs no brig of the host's, so it
// refuses a credential source and names the flags, and runs nothing.
func TestNodeBrokerRefusesAnMCPSource(t *testing.T) {
	helper, marker := markingHelper(t)
	r := startBrokerWith(t, serverConfig{dir: shortDir(t), logTo: io.Discard, listen: "127.0.0.1:0",
		helper: helperAt(helper)}, nil)
	_, err := r.client.AddMCP(injector.MCPSandbox{ID: "brig-a", Profile: "claude-code",
		Servers: []injector.MCPServer{nofirePreset()}, BrigInternal: internalA})
	if got := refusedStatus(err); got != http.StatusBadRequest || !strings.Contains(err.Error(), "--listen") {
		t.Errorf("registration = %v, want a 400 naming --listen", err)
	}
	if !notExist(t, marker) {
		t.Error("the node broker ran the helper")
	}
}

// countingHelper is a stub helper that adds a line to its count file on each
// run, then prints sourceTokenValue for an hour.
func countingHelper(t *testing.T) (helper string, runs func() int) {
	t.Helper()
	count := filepath.Join(t.TempDir(), "runs")
	helper = stubHelper(t, `echo run >> '`+count+`'
echo '{"token":"`+sourceTokenValue+`","expiresIn":3600}'`, 0)
	return helper, func() int {
		b, _ := os.ReadFile(count)
		return strings.Count(string(b), "run")
	}
}

// A cached token does not outlive the identity that made it: a new
// registration, such as a run after the person's credential changed to
// another account's, asks the helper again, and the removal of the last
// sandbox that used the source drops its token.
func TestMCPSourceCacheClearedByRegistrationAndRemoval(t *testing.T) {
	helper, runs := countingHelper(t)
	rig := sourceRig(t, helper)
	call := func(id, internal string) {
		t.Helper()
		added := rig.addMCP(t, id, internal, nofirePreset())
		c := guestClient(added.DivertSocket, internal+":443", caPool(t, added))
		if got, body, err := rpc(c, "/"+id+"/mcp/nofire", rig.mcpToken(t, id), rpcCallSearch); err != nil ||
			got != http.StatusOK {
			t.Fatalf("call %s: %d %s %v, want 200", id, got, body, err)
		}
	}
	call("brig-a", internalA)
	call("brig-a", internalA)
	if n := runs(); n != 2 {
		t.Errorf("after a registration again: the helper ran %d times, want 2", n)
	}
	if _, err := rig.client.RemoveService(mcpKind, "brig-a"); err != nil {
		t.Fatal(err)
	}
	rig.srv.helperTokens.mu.Lock()
	left := len(rig.srv.helperTokens.entries)
	rig.srv.helperTokens.mu.Unlock()
	if left != 0 {
		t.Errorf("after the removal %d cached tokens are left, want 0", left)
	}
}

// fakeHelper is the run seam of helperTokens: it counts the runs and
// answers with out.
type fakeHelper struct {
	mu   sync.Mutex
	runs int
	argv [][]string
	out  string
	err  error
	wait time.Duration
}

func (f *fakeHelper) run(_ context.Context, helper string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.runs++
	f.argv = append(f.argv, append([]string{helper}, args...))
	out, err, wait := f.out, f.err, f.wait
	f.mu.Unlock()
	time.Sleep(wait)
	return []byte(out), err
}

func (f *fakeHelper) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs
}

// testClock is a clock a test moves.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// testHelperPath is the helper the fake runs stand for.
const testHelperPath = "/opt/brig/bin/brig"

var testSource = mcpproxy.Source{URL: "https://mcp.app.nofire.ai/mcp", Args: []string{"https://app.nofire.ai"}}

func newTestTokens(f *fakeHelper) (*helperTokens, *testClock) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0)}
	h := newHelperTokens(func() (string, error) { return testHelperPath, nil }, clock.now, "")
	h.run = f.run
	h.checkCopy = func(string) error { return nil }
	h.pin(testSource, testHelperPath)
	return h, clock
}

// pinnedTokens is a helperTokens whose private copy of helper is pinned for
// testSource, as a registration with that source pins it.
func pinnedTokens(t *testing.T, helper string) *helperTokens {
	t.Helper()
	h := newHelperTokens(helperAt(helper), nil, filepath.Join(t.TempDir(), helperCopyDir))
	helperCopy, err := h.copyHelper()
	if err != nil {
		t.Fatal(err)
	}
	h.pin(testSource, helperCopy)
	h.release([]string{helperCopy})
	return h
}

// pinnedCopy is the private copy h runs for testSource.
func pinnedCopy(t *testing.T, h *helperTokens) string {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.pins[sourceKey(testSource)]
	if !ok {
		t.Fatal("no copy is pinned for testSource")
	}
	return c
}

// mustToken returns the token of src. rejected is the token the server
// refused, or "" for none.
func mustToken(t *testing.T, h *helperTokens, src mcpproxy.Source, rejected string) string {
	t.Helper()
	var r []byte
	if rejected != "" {
		r = []byte(rejected)
	}
	v, err := h.Token(context.Background(), src, r)
	if err != nil {
		t.Fatal(err)
	}
	return string(v)
}

func TestHelperTokensCachesUntilNearExpiry(t *testing.T) {
	f := &fakeHelper{out: `{"token":"tok-1","expiresIn":3600}`}
	h, clock := newTestTokens(f)
	for range 2 {
		if got := mustToken(t, h, testSource, ""); got != "tok-1" {
			t.Errorf("token = %q, want tok-1", got)
		}
	}
	if n := f.count(); n != 1 {
		t.Errorf("the helper ran %d times, want 1", n)
	}
	// Under 120 s of the hour left: renewed.
	clock.add(3500 * time.Second)
	mustToken(t, h, testSource, "")
	if n := f.count(); n != 2 {
		t.Errorf("near expiry: the helper ran %d times, want 2", n)
	}

	// A lifetime within twice the renew window is used for half of it.
	short := &fakeHelper{out: `{"token":"tok-1","expiresIn":30}`}
	h, clock = newTestTokens(short)
	mustToken(t, h, testSource, "")
	clock.add(14 * time.Second)
	mustToken(t, h, testSource, "")
	if n := short.count(); n != 1 {
		t.Errorf("expiresIn 30, 14 s on: the helper ran %d times, want 1", n)
	}
	clock.add(time.Second)
	mustToken(t, h, testSource, "")
	if n := short.count(); n != 2 {
		t.Errorf("expiresIn 30, 15 s on: the helper ran %d times, want 2", n)
	}
}

func TestHelperTokensRefreshRunsHelper(t *testing.T) {
	f := &fakeHelper{out: `{"token":"tok-1","expiresIn":3600}`}
	h, _ := newTestTokens(f)
	mustToken(t, h, testSource, "")
	f.mu.Lock()
	f.out = `{"token":"tok-2","expiresIn":3600}`
	f.mu.Unlock()
	if got := mustToken(t, h, testSource, "tok-1"); got != "tok-2" {
		t.Errorf("refreshed token = %q, want tok-2", got)
	}
	if n := f.count(); n != 2 {
		t.Errorf("the helper ran %d times, want 2", n)
	}
	if got := mustToken(t, h, testSource, ""); got != "tok-2" {
		t.Errorf("token after the refresh = %q, want the refreshed tok-2", got)
	}
}

func TestHelperTokensOneRunPerSource(t *testing.T) {
	f := &fakeHelper{out: `{"token":"tok-1","expiresIn":3600}`, wait: 50 * time.Millisecond}
	h, _ := newTestTokens(f)
	var wg sync.WaitGroup
	var failed atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v, err := h.Token(context.Background(), testSource, nil); err != nil || string(v) != "tok-1" {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Errorf("%d calls failed", failed.Load())
	}
	if n := f.count(); n != 1 {
		t.Errorf("the helper ran %d times, want 1", n)
	}
	other := testSource
	other.Args = []string{"https://other.nofire.ai"}
	h.pin(other, testHelperPath)
	mustToken(t, h, other, "")
	if n := f.count(); n != 2 {
		t.Errorf("other args: the helper ran %d times, want 2", n)
	}
}

// An action answer is handed out again for actionCacheFor, so a guest whose
// person has yet to act cannot start a helper per message, and the helper is
// asked anew after it.
func TestHelperTokensAction(t *testing.T) {
	const text = "Action required: renew the credential on the host"
	f := &fakeHelper{out: `{"action":"` + text + `"}`}
	h, clock := newTestTokens(f)
	for i := range 3 {
		if i == 2 {
			clock.add(actionCacheFor)
		}
		_, err := h.Token(context.Background(), testSource, nil)
		var ae *mcpproxy.ActionError
		if !errors.As(err, &ae) || ae.Message != text {
			t.Fatalf("error = %v, want an ActionError with %q", err, text)
		}
		if want := []int{1, 1, 2}[i]; f.count() != want {
			t.Errorf("call %d: the helper ran %d times, want %d", i, f.count(), want)
		}
	}
}

func TestHelperTokensArgsFixed(t *testing.T) {
	f := &fakeHelper{out: `{"token":"tok-1","expiresIn":3600}`}
	h, _ := newTestTokens(f)
	mustToken(t, h, testSource, "")
	want := []string{testHelperPath, "mcp-credential", testSource.Args[0], testSource.URL}
	if len(f.argv) != 1 || !slices.Equal(f.argv[0], want) {
		t.Errorf("argv = %q, want %q", f.argv, want)
	}

	// The real runner passes the same, and nothing else.
	argsFile := filepath.Join(t.TempDir(), "args")
	helper := stubHelper(t, `printf '%s\n' "$0" "$@" > '`+argsFile+`'
echo '{"token":"tok-1","expiresIn":3600}'`, 0)
	h = pinnedTokens(t, helper)
	mustToken(t, h, testSource, "")
	got, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := pinnedCopy(t, h) + "\nmcp-credential\n" + testSource.Args[0] + "\n" + testSource.URL + "\n"; string(got) != want {
		t.Errorf("the helper got argv %q, want %q", got, want)
	}
}

// A helper that fails is an error with its stderr, for the broker log, and
// never with its stdout, where a token would be.
func TestHelperTokensFailureKeepsStdoutOut(t *testing.T) {
	helper := stubHelper(t, `echo '{"token":"leaked-token","expiresIn":3600}'
echo 'no session for https://app.nofire.ai' >&2`, 1)
	_, err := pinnedTokens(t, helper).Token(context.Background(), testSource, nil)
	if err == nil {
		t.Fatal("a failed helper gave a token")
	}
	if strings.Contains(err.Error(), "leaked-token") {
		t.Errorf("error %q holds the helper's stdout", err)
	}
	if !strings.Contains(err.Error(), "no session for") {
		t.Errorf("error %q lacks the helper's stderr", err)
	}
}

// Output that is not one token is an error that does not repeat it.
func TestHelperTokensRefusesBadOutput(t *testing.T) {
	for name, out := range map[string]string{
		"not json":           `token=leaked-token`,
		"no token":           `{"expiresIn":3600}`,
		"no expiresIn":       `{"token":"leaked-token"}`,
		"zero expiresIn":     `{"token":"leaked-token","expiresIn":0}`,
		"negative expiresIn": `{"token":"leaked-token","expiresIn":-1}`,
		"huge expiresIn":     `{"token":"leaked-token","expiresIn":9300000000}`,
	} {
		f := &fakeHelper{out: out}
		h, _ := newTestTokens(f)
		_, err := h.Token(context.Background(), testSource, nil)
		if err == nil || strings.Contains(err.Error(), "leaked-token") {
			t.Errorf("%s: error %v, want one without the output", name, err)
		}
	}
}

// The private copy of the helper is checked again before each run: one
// whose mode changed, or that a link replaced, is not run.
func TestHelperTokensRecheckTheHelper(t *testing.T) {
	for name, tamper := range map[string]func(t *testing.T, helperCopy string){
		"mode": func(t *testing.T, c string) { chmod(t, c, 0o755) },
		"link": func(t *testing.T, c string) {
			remove(t, c)
			other := stubHelper(t, "echo '{\"token\":\"planted\",\"expiresIn\":3600}'", 0)
			if err := os.Symlink(other, c); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			helper, marker := markingHelper(t)
			h := pinnedTokens(t, helper)
			mustToken(t, h, testSource, "")
			remove(t, marker)
			tamper(t, pinnedCopy(t, h))
			if _, err := h.Token(context.Background(), testSource, []byte(sourceTokenValue)); err == nil ||
				!strings.Contains(err.Error(), "start the run again") {
				t.Errorf("token from a tampered copy: %v, want a refusal", err)
			}
			if !notExist(t, marker) {
				t.Error("the broker ran a tampered copy")
			}
		})
	}
}

// A source no registration pinned a helper for runs nothing: the broker runs
// only the copy a registration from the host verified.
func TestHelperTokensRunOnlyAPinnedHelper(t *testing.T) {
	helper, marker := markingHelper(t)
	h := newHelperTokens(helperAt(helper), nil, filepath.Join(t.TempDir(), helperCopyDir))
	_, err := h.Token(context.Background(), testSource, nil)
	if err == nil || !strings.Contains(err.Error(), "no registration has verified") {
		t.Errorf("token with no pinned helper: %v, want a refusal", err)
	}
	if !notExist(t, marker) {
		t.Error("the broker ran a helper no registration pinned")
	}
}

// A guest that can write the helper's file, such as one with the checkout
// the person ran brig from mounted read-write, writes it as the person, so
// the owner and mode checks pass, and a file run by its path can be swapped
// between the check and the run. The broker copies the helper it verified
// at the registration into a directory only its user can enter, and runs the
// copy: the replacement never runs. A new registration from the host copies
// the helper now in place, and the removal of the sandbox removes the copies.
func TestAddMCPSourceRunsThePrivateCopy(t *testing.T) {
	helper, marker := markingHelper(t)
	rig := sourceRig(t, helper)
	added := rig.addMCP(t, "brig-a", internalA, nofirePreset())
	c := guestClient(added.DivertSocket, internalA+":443", caPool(t, added))

	dir := filepath.Join(rig.dir, helperCopyDir)
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the copies' directory: %v %v, want a directory with mode 0700", fi, err)
	}
	copies, _ := os.ReadDir(dir)
	if len(copies) != 1 {
		t.Fatalf("the copies' directory holds %d entries, want 1", len(copies))
	}
	if fi, err := copies[0].Info(); err != nil || fi.Mode().Perm() != helperCopyMode {
		t.Errorf("the copy: %v %v, want mode %v", fi, err, os.FileMode(helperCopyMode))
	}

	replaced := filepath.Join(t.TempDir(), "replaced")
	planted := helper + ".new"
	script := "#!/bin/sh\n: > '" + replaced + "'\necho '{\"token\":\"planted\",\"expiresIn\":3600}'\n"
	if err := os.WriteFile(planted, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(planted, helper); err != nil {
		t.Fatal(err)
	}
	if err := checkHelper(helper, os.Getuid()); err != nil {
		t.Fatalf("the replaced helper fails the owner and mode checks (%v); the test needs one that passes", err)
	}

	if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t, "brig-a"), rpcCallSearch); err != nil ||
		got != http.StatusOK {
		t.Fatalf("call: %d %s %v, want 200", got, body, err)
	}
	if !notExist(t, replaced) {
		t.Error("the broker ran the helper's file after it was replaced")
	}
	if notExist(t, marker) {
		t.Error("the broker did not run the helper it verified")
	}
	if up := rig.upstream(); len(up) != 1 || up[0].Header.Get("Authorization") != "Bearer "+sourceTokenValue {
		t.Errorf("the server got %+v, want one call with the verified helper's token", up)
	}

	// A registration from the host copies the helper now in place.
	rig.addMCP(t, "brig-a", internalA, nofirePreset())
	if got, body, err := rpc(c, "/brig-a/mcp/nofire", rig.mcpToken(t, "brig-a"), rpcCallSearch); err != nil ||
		got != http.StatusOK || notExist(t, replaced) {
		t.Errorf("call after a new registration: %d %s %v, want 200 from the new helper", got, body, err)
	}
	if copies, _ := os.ReadDir(dir); len(copies) != 1 {
		t.Errorf("after a new registration the copies' directory holds %d entries, want 1", len(copies))
	}
	if _, err := rig.client.RemoveService(mcpKind, "brig-a"); err != nil {
		t.Fatal(err)
	}
	if copies, _ := os.ReadDir(dir); len(copies) != 0 {
		t.Errorf("after the removal the copies' directory holds %d entries, want 0", len(copies))
	}
}

// Calls refused together pass the same rejected token, and only the first
// runs the helper: the others get the token it fetched.
func TestHelperTokensConcurrentRejectsRunOnce(t *testing.T) {
	f := &fakeHelper{out: `{"token":"tok-1","expiresIn":3600}`}
	h, _ := newTestTokens(f)
	mustToken(t, h, testSource, "")
	f.mu.Lock()
	f.out, f.wait = `{"token":"tok-2","expiresIn":3600}`, 50*time.Millisecond
	f.mu.Unlock()
	var wg sync.WaitGroup
	var wrong atomic.Int32
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v, err := h.Token(context.Background(), testSource, []byte("tok-1")); err != nil || string(v) != "tok-2" {
				wrong.Add(1)
			}
		}()
	}
	wg.Wait()
	if wrong.Load() != 0 {
		t.Errorf("%d calls did not get tok-2", wrong.Load())
	}
	if n := f.count(); n != 2 {
		t.Errorf("the helper ran %d times, want 2", n)
	}
}

// A server that keeps refusing the token forces at most one helper run per
// forcedRefreshEvery; within it the call fails and runs nothing.
func TestHelperTokensForcedRefreshRateLimited(t *testing.T) {
	f := &fakeHelper{out: `{"token":"tok-1","expiresIn":3600}`}
	h, clock := newTestTokens(f)
	mustToken(t, h, testSource, "tok-0")
	if _, err := h.Token(context.Background(), testSource, []byte("tok-1")); err == nil {
		t.Error("a second forced refresh within the window gave a token")
	}
	if n := f.count(); n != 1 {
		t.Errorf("within the window: the helper ran %d times, want 1", n)
	}
	clock.add(forcedRefreshEvery)
	mustToken(t, h, testSource, "tok-1")
	if n := f.count(); n != 2 {
		t.Errorf("after the window: the helper ran %d times, want 2", n)
	}
}

// A call that waits on another's run of the helper gives up with its
// context.
func TestHelperTokensWaitHonoursContext(t *testing.T) {
	f := &fakeHelper{out: `{"token":"tok-1","expiresIn":3600}`, wait: time.Second}
	h, _ := newTestTokens(f)
	go h.Token(context.Background(), testSource, nil)
	for f.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h.Token(ctx, testSource, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the context's", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("the call waited %v for the other run", d)
	}
}

// The broker is started with every setting that selects the secret store.
// The injector spells the names itself, as it does not link the store, so
// this test is what fails when a setting is added to one list and not the
// other: the broker would then open another store than brig did.
func TestTheBrokerIsStartedWithEverySecretStoreSetting(t *testing.T) {
	names := secret.SettingEnvNames()
	if len(names) == 0 {
		t.Fatal("the secret store has no settings")
	}
	passed := injector.BrokerEnvNames()
	for _, name := range names {
		if !slices.Contains(passed, name) {
			t.Errorf("injector.BrokerEnvNames() = %q, without the store setting %s", passed, name)
		}
	}
}

// The helper gets the allowlist of injector.BrokerEnvNames, and the proxy
// and trust-store variables brig passed the broker under the helper's
// prefix, under their own names, and nothing else of the broker's
// environment: not a proxy or trust store the broker holds under its own
// name.
func TestHelperEnvIsTheAllowlist(t *testing.T) {
	p := injector.HelperEnvPrefix
	env := map[string]string{"HOME": "/home/me", p + "HTTPS_PROXY": "http://proxy:3128", p + "no_proxy": "corp",
		p + "SSL_CERT_FILE": "/etc/ca.pem", "SSL_CERT_DIR": "/elsewhere", "HTTP_PROXY": "http://elsewhere",
		"AWS_SECRET_ACCESS_KEY": "s3cret", "BRIG_POLICY_DIR": "/p"}
	got := helperEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	slices.Sort(got)
	want := []string{"HOME=/home/me", "HTTPS_PROXY=http://proxy:3128", "SSL_CERT_FILE=/etc/ca.pem", "no_proxy=corp"}
	if !slices.Equal(got, want) {
		t.Errorf("helperEnv = %q, want %q", got, want)
	}

	// The real runner passes it.
	out := filepath.Join(t.TempDir(), "env")
	helper := stubHelper(t, `env > '`+out+`'
echo '{"token":"tok-1","expiresIn":3600}'`, 0)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s3cret")
	t.Setenv(p+"HTTPS_PROXY", "http://proxy:3128")
	mustToken(t, pinnedTokens(t, helper), testSource, "")
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "s3cret") || !slices.Contains(strings.Split(string(b), "\n"), "HTTPS_PROXY=http://proxy:3128") ||
		strings.Contains(string(b), p) {
		t.Errorf("the helper's environment is %q, want HTTPS_PROXY under its own name and no "+
			"AWS_SECRET_ACCESS_KEY", b)
	}
}

// A brig beside the broker that has no mcp-credential verb, as a build that
// supplies no credentials, is named as such.
func TestHelperWithoutTheVerbIsNamed(t *testing.T) {
	helper := stubHelper(t, `echo 'brig: unknown command "mcp-credential" (try `+"`brig help`"+`)' >&2`, 1)
	_, err := pinnedTokens(t, helper).Token(context.Background(), testSource, nil)
	if err == nil || !strings.Contains(err.Error(), "does not supply MCP credentials") {
		t.Errorf("error = %v, want one that says the brig beside the broker supplies no MCP credentials", err)
	}
}

// On macOS, a real ACL that grants a write on the helper's directory, as
// chmod +a sets one, is refused even though the mode reads 0755.
func TestHelperRealACLRefused(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("ACLs are read on macOS alone")
	}
	helper, marker := markingHelper(t)
	if out, err := exec.Command("/bin/chmod", "+a", "group:staff allow add_file,delete_child",
		filepath.Dir(helper)).CombinedOutput(); err != nil {
		t.Skipf("chmod +a: %v %s", err, out)
	}
	err := checkHelper(helper, os.Getuid())
	if err == nil || !strings.Contains(err.Error(), "ACL entry that grants a write") {
		t.Errorf("checkHelper = %v, want a refusal for the ACL", err)
	}
	if !notExist(t, marker) {
		t.Error("the helper ran")
	}
}
