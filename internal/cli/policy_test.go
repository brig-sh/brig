package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

func writePolicyFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name+".yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const noNetBody = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: no-net\n  description: nothing outbound\n" +
	"spec:\n  egress:\n    default: deny\n    allow:\n      - host: api.anthropic.com\n"

// A fresh install has no policy directory or policies in it. ls says so
// rather than printing nothing, so the reader knows the emptiness is
// expected and how to fix it.
func TestListPoliciesEmpty(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	out, err := captureStdout(t, listPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "no policies yet") {
		t.Errorf("empty directory did not say so: %q", out)
	}
}

func TestListPoliciesSortedAndSkipsABadFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "b", "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: zzz\nspec:\n  egress:\n    default: allow\n")
	writePolicyFile(t, dir, "a", noNetBody)
	writePolicyFile(t, dir, "bad", "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: broken\nunexpected: true\nspec:\n  egress:\n    default: deny\n")

	// listPolicies never fails the command over one bad file: the failure
	// shows up on stderr, not as a returned error, so one broken policy
	// does not hide the ones that work.
	var out string
	warning := captureStderr(t, func() {
		var err error
		out, err = captureStdout(t, listPolicies)
		if err != nil {
			t.Fatalf("listPolicies returned an error over one bad file: %v", err)
		}
	})
	if !strings.Contains(warning, "bad.yaml") {
		t.Errorf("the broken file was not named on stderr: %q", warning)
	}
	if !strings.Contains(out, "no-net") || !strings.Contains(out, "zzz") {
		t.Errorf("both good policies were not listed: %q", out)
	}
	if strings.Index(out, "no-net") > strings.Index(out, "zzz") {
		t.Errorf("policies are not sorted by name: %q", out)
	}
}

// A policy nothing binds gets no second line: the common case stays one
// line per policy, the way it always has.
func TestListPoliciesOmitsBoundToWhenNothingBinds(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	out, err := captureStdout(t, listPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "bound to") {
		t.Errorf("an unbound policy printed a bound to line: %q", out)
	}
}

// --force on rm, or on an edit's rename, leaves a binding pointing at a
// name nothing declares. Both say so at the time and then nothing does, so
// the listing is where that leftover has to reappear -- otherwise the only
// way to find it is running check against every profile in turn.
func TestListPoliciesSurfacesAnOrphanedBinding(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	if err := removePolicy([]string{"no-net", "--force"}); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, listPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "no-net") || !strings.Contains(out, "not loaded") ||
		!strings.Contains(out, "claude-code") {
		t.Errorf("the orphaned binding was not surfaced: %q", out)
	}
	// no-net was the only policy and is gone, so the listing is otherwise
	// empty -- but having nothing to manage and having a leftover to clean
	// up are different states, and saying both at once contradicts itself.
	if strings.Contains(out, "no policies yet") {
		t.Errorf("said \"no policies yet\" above an orphaned binding: %q", out)
	}
}

func TestListPoliciesShowsAProfileAttachment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, listPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "bound to: claude-code") {
		t.Errorf("the profile attachment was not listed: %q", out)
	}
}

func TestListPoliciesShowsASessionAttachment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code", "-n", "work"}); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, listPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "bound to: claude-code -n work") {
		t.Errorf("the session attachment was not listed: %q", out)
	}
}

func TestListPoliciesShowsAnInlineDeclaration(t *testing.T) {
	policyDir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", policyDir)
	writePolicyFile(t, policyDir, "no-net", noNetBody)
	t.Setenv("BRIG_PROFILE_DIR", writeProfile(t, `
name: mytool
image: ghcr.io/brig-sh/mytool:latest
guestHome: /home/mytool
binary: mytool
mem: 1024
cpus: 1
policy: [no-net]
`))
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, listPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "bound to: mytool (inline)") {
		t.Errorf("the inline declaration was not listed: %q", out)
	}
}

// Listing policies never depended on attachments.yaml before attach
// existed, and it must not start failing outright just because that file
// is broken -- diagnosing a policy problem is exactly when brig policies
// still needs to work.
func TestListPoliciesToleratesAMalformedAttachmentsFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := os.WriteFile(filepath.Join(dir, "attachments.yaml"),
		[]byte("profiles: [this is not valid: yaml structure"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out string
	warning := captureStderr(t, func() {
		var err error
		out, err = captureStdout(t, listPolicies)
		if err != nil {
			t.Fatalf("listPolicies returned an error over a broken attachments.yaml: %v", err)
		}
	})
	if !strings.Contains(out, "no-net") {
		t.Errorf("the policy was not listed: %q", out)
	}
	if warning == "" {
		t.Error("a broken attachments.yaml was not reported on stderr")
	}
}

// A directory listPolicies cannot even read is a different failure from an
// empty one: LoadAll returns a nil map only for that case, and "no policies
// yet" would be the wrong thing to say -- the truth is brig could not look.
func TestListPoliciesReturnsAnErrorForAnUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode-000 directory, so this cannot be reproduced")
	}
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)

	out, err := captureStdout(t, listPolicies)
	if err == nil {
		t.Fatal("listPolicies returned nil for an unreadable directory")
	}
	if strings.Contains(out, "no policies yet") {
		t.Errorf("an unreadable directory was reported as having no policies: %q", out)
	}
}

// create writes a starter document and opens it in the editor -- a no-op
// editor here, since the point of this test is what got written to disk.
func TestCreatePolicyWritesAStarter(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	stubEditor(t, `true`)

	if err := createPolicy([]string{"no-net"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "no-net.yaml")
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("nothing was written: %v", err)
	}
	if !strings.Contains(string(blob), "name: no-net") {
		t.Errorf("the starter is not a policy named no-net:\n%s", blob)
	}
	if _, err := readPolicyFile(path); err != nil {
		t.Errorf("the starter does not parse and validate on its own: %v", err)
	}
}

// attachments.yaml is the attachment record, and LoadAll skips it, so a
// policy by that name would be invisible to every command and writing it
// would destroy whatever the record held. Refused either way: --force
// replaces a policy you own, not brig's own bookkeeping.
func TestCreatePolicyRefusesAReservedName(t *testing.T) {
	for _, force := range []string{"", "--force"} {
		name := "plain"
		if force != "" {
			name = "force"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			loadTestProfiles(t)
			if err := attachPolicy([]string{"no-net", "claude-code"}); err == nil {
				t.Fatal("expected the attach to fail: no-net does not exist here")
			}
			// A real record to destroy, written the way attach writes one.
			var a policy.Attachments
			a.AttachToProfile("no-net", "claude-code")
			if err := a.Save(dir); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(dir, "attachments.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			stubEditor(t, `echo should not run >&2; exit 1`)

			args := []string{"attachments"}
			if force != "" {
				args = append(args, force)
			}
			err = createPolicy(args)
			if err == nil {
				t.Fatalf("create %v was accepted", args)
			}
			if !strings.Contains(err.Error(), "reserved") {
				t.Errorf("the error does not say the name is reserved: %v", err)
			}
			after, readErr := os.ReadFile(filepath.Join(dir, "attachments.yaml"))
			if readErr != nil {
				t.Fatalf("the attachment record was removed: %v", readErr)
			}
			if string(after) != string(before) {
				t.Errorf("the attachment record was overwritten:\n%s", after)
			}
		})
	}
}

// A starter document is generated bytes, but the file it would replace might
// carry real edits -- create refuses to overwrite one without --force.
func TestCreatePolicyRefusesAnExistingFileWithoutForce(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `echo should not run >&2; exit 1`)

	if err := createPolicy([]string{"no-net"}); err == nil {
		t.Fatal("create overwrote an existing file without --force")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != noNetBody {
		t.Errorf("the existing file was changed:\n%s", after)
	}
}

// --force overrides the refusal above, and works whether it is typed before
// or after the name -- flag.Parse stops at the first bare word, so a flag
// after the name has to be lifted and re-parsed rather than left in Args.
func TestCreatePolicyForceOverwritesFlagAfterName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `sed -i.bak 's/^  description:$/  description: replaced/' "$1"`)

	if err := createPolicy([]string{"no-net", "--force"}); err != nil {
		t.Fatalf("create --force after the name failed: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "no-net.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "replaced") {
		t.Errorf("the starter did not replace the old file:\n%s", after)
	}
}

// When the editor fails, create is left half done unless it also removes
// the starter it just wrote -- otherwise the command reports failure but
// brig policies lists the policy anyway, and a retry refuses because the
// file is already there.
func TestCreatePolicyRemovesTheStarterWhenTheEditorFails(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	stubEditor(t, `exit 1`)

	if err := createPolicy([]string{"no-net"}); err == nil {
		t.Fatal("create succeeded despite the editor failing")
	}
	if _, err := os.Stat(filepath.Join(dir, "no-net.yaml")); !os.IsNotExist(err) {
		t.Errorf("the starter was left on disk after the editor failed (stat err = %v)", err)
	}
}

// --force's overwrite is a different case: the file the editor failed to
// touch already existed before create ran, so removing it would leave the
// user with no file at all where they had one a moment ago.
func TestCreatePolicyForceKeepsTheFileWhenTheEditorFails(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `exit 1`)

	if err := createPolicy([]string{"no-net", "--force"}); err == nil {
		t.Fatal("create succeeded despite the editor failing")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("--force's file was removed after the editor failed, leaving none at all: %v", err)
	}
	if string(after) != noNetBody {
		t.Errorf("--force overwrote the real file with the starter before the editor even ran, "+
			"so the failing editor left the starter behind instead of the original content:\n%s", after)
	}
}

// The starter used to be written straight over path before the editor ran,
// so a --force whose editor then failed left the real content replaced by
// the blank starter -- the command reported failure, but the original was
// already gone. Written beside path instead and only renamed into place
// once the save parses, so a failing editor can never destroy it.
func TestCreatePolicyForceDoesNotLoseContentWhenTheEditorFails(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	const original = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: no-net\n" +
		"  description: MY REAL CONTENT, DO NOT LOSE THIS\nspec:\n  egress:\n    default: deny\n"
	path := writePolicyFile(t, dir, "no-net", original)
	stubEditor(t, `exit 1`)

	if err := createPolicy([]string{"no-net", "--force"}); err == nil {
		t.Fatal("create succeeded despite the editor failing")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != original {
		t.Errorf("the real content was lost:\nwant %q\ngot  %q", original, after)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("a temp file was left behind: %v", e.Name())
		}
	}
}

// The same content must survive an editor that runs but produces something
// that does not parse: --force still must not touch the real file until
// the new content is known to be good.
func TestCreatePolicyForceDoesNotLoseContentOnABrokenSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	const original = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: no-net\n" +
		"  description: MY REAL CONTENT, DO NOT LOSE THIS\nspec:\n  egress:\n    default: deny\n"
	path := writePolicyFile(t, dir, "no-net", original)
	stubEditor(t, `printf 'name: [unclosed\n' > "$1"`)

	err := createPolicy([]string{"no-net", "--force"})
	if err == nil {
		t.Fatal("create succeeded despite an unparseable save")
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != original {
		t.Errorf("the real content was lost:\nwant %q\ngot  %q", original, after)
	}
	scratchPath := strings.TrimSpace(strings.SplitAfter(err.Error(), "your edit is still at ")[1])
	if _, statErr := os.Stat(scratchPath); statErr != nil {
		t.Errorf("the error names a scratch file that does not exist: %v", statErr)
	}
}

// The name lives inside the file, not the filename, so a duplicate is
// possible even when the target path itself is free. create checks the
// name against every policy that already loads, not just the path it is
// about to write, and --force does not help here: forcing would only add
// a second file declaring the same name.
func TestCreatePolicyRefusesANameTakenByAnotherFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	other := writePolicyFile(t, dir, "custom", noNetBody) // declares name: no-net
	stubEditor(t, `echo should not run >&2; exit 1`)

	for _, args := range [][]string{{"no-net"}, {"no-net", "--force"}} {
		if err := createPolicy(args); err == nil {
			t.Fatalf("createPolicy(%v) = nil, want an error: no-net is custom.yaml's name", args)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "no-net.yaml")); err == nil {
		t.Error("create wrote no-net.yaml despite the name being taken by custom.yaml")
	}
	after, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != noNetBody {
		t.Errorf("custom.yaml was changed:\n%s", after)
	}
}

// A directory create cannot even read is a different failure from a clean
// namespace to write into: LoadAll returns a nil map only for that case,
// and create must surface it rather than press on toward MkdirAll/WriteFile.
func TestCreatePolicyReturnsAnErrorForAnUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode-000 directory, so this cannot be reproduced")
	}
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	stubEditor(t, `echo should not run >&2; exit 1`)

	if err := createPolicy([]string{"no-net"}); err == nil {
		t.Fatal("createPolicy returned nil for an unreadable directory")
	}
}

// show prints YAML by default, and works whether --json is typed before or
// after the name -- the same flag-after-a-bare-word case create's force
// flag has.
func TestShowPolicyJSONFlagAfterName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)

	out, err := captureStdout(t, func() error { return showPolicy([]string{"no-net"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "name: no-net") {
		t.Errorf("plain show is not YAML naming the policy: %q", out)
	}

	out, err = captureStdout(t, func() error { return showPolicy([]string{"no-net", "--json"}) })
	if err != nil {
		t.Fatalf("show --json after the name failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("show --json did not print valid JSON: %v\n%s", err, out)
	}
	meta, _ := decoded["metadata"].(map[string]any)
	if meta["name"] != "no-net" {
		t.Errorf("show --json printed the wrong policy: %v", decoded)
	}
}

// create checks the name before it ever builds a path from it, so a name
// like "../../notes" is refused rather than joined into a path that escapes
// the policy directory.
func TestCreatePolicyRefusesAnUnsafeNameBeforeTouchingDisk(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	stubEditor(t, `echo should not run >&2; exit 1`)

	if err := createPolicy([]string{"../../escape"}); err == nil {
		t.Fatal("an unsafe name was accepted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("create wrote something despite the unsafe name: %v", entries)
	}
}

// The starter template writes the name into the document unquoted, so a
// name YAML would read back as something else must be refused here, before
// create ever writes the file -- not just when a document is later parsed.
func TestCreatePolicyRefusesAnAmbiguousNameBeforeTouchingDisk(t *testing.T) {
	for _, name := range []string{"no", "0x10"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			stubEditor(t, `echo should not run >&2; exit 1`)

			if err := createPolicy([]string{name}); err == nil {
				t.Fatal("an ambiguous name was accepted")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("create wrote something despite the ambiguous name: %v", entries)
			}
		})
	}
}

func TestShowUnknownPolicy(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	err := showPolicy([]string{"ghost"})
	if err == nil || !strings.Contains(err.Error(), "unknown policy") {
		t.Errorf("wrong error for an unknown name: %v", err)
	}
}

// lookupPolicy backs show, edit and rm alike, so an unreadable directory
// must surface as that failure through all three, not as "unknown policy"
// -- which would point the user at `brig policies`, and that would also
// fail to read the same directory.
func TestShowEditRemoveReportAnUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode-000 directory, so this cannot be reproduced")
	}
	for _, run := range []struct {
		name string
		call func() error
	}{
		{"show", func() error { return showPolicy([]string{"no-net"}) }},
		{"edit", func() error { return editPolicy([]string{"no-net"}) }},
		{"rm", func() error { return removePolicy([]string{"no-net"}) }},
	} {
		t.Run(run.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			if err := os.Chmod(dir, 0o000); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dir, 0o700)

			err := run.call()
			if err == nil {
				t.Fatal("returned nil for an unreadable directory")
			}
			if strings.Contains(err.Error(), "unknown policy") {
				t.Errorf("an unreadable directory was reported as an unknown policy: %v", err)
			}
		})
	}
}

func TestEditPolicyOpensAndSavesChanges(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `sed 's/^  description: nothing outbound$/  description: edited/' "$1" > "$1.new" && mv "$1.new" "$1"`)

	if err := editPolicy([]string{"no-net"}); err != nil {
		t.Fatalf("editing failed: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "description: edited") {
		t.Errorf("the editor's changes are not on disk:\n%s", after)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the scratch copy was not cleaned up: %v", entries)
	}
}

// The final write goes through a temp file in the same directory, then a
// rename, rather than truncating entry.Path in place -- so a crash between
// those two steps cannot leave it half written. The rename must not change
// the file's mode, and must leave no .tmp file behind either.
func TestEditPolicyWriteBackPreservesModeAndLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `sed 's/^  description: nothing outbound$/  description: edited/' "$1" > "$1.new" && mv "$1.new" "$1"`)

	if err := editPolicy([]string{"no-net"}); err != nil {
		t.Fatalf("editing failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("file mode changed to %v after edit, want 0644", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("a temp file was left behind: %v", e.Name())
		}
	}
}

// The rename replaces the file outright, so a mode other than the 0644
// every policy starts with has to be carried over by hand -- the previous
// test alone would not catch a regression here, since 0644 in and 0644 out
// looks identical whether the mode was preserved or just hardcoded again.
func TestEditPolicyPreservesANonDefaultMode(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	stubEditor(t, `sed 's/^  description: nothing outbound$/  description: edited/' "$1" > "$1.new" && mv "$1.new" "$1"`)

	if err := editPolicy([]string{"no-net"}); err != nil {
		t.Fatalf("editing failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file mode changed to %v after edit, want 0600 preserved", info.Mode().Perm())
	}
}

// edit validates before saving: a broken save does not reach the real file
// at all, and the edit itself is not lost -- it stays in the scratch copy
// the error names.
func TestEditPolicyLeavesTheRealFileUntouchedOnABrokenSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `printf 'name: [unclosed\n' > "$1"`)

	err := editPolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("a broken save was accepted")
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("the file was removed: %v", readErr)
	}
	if string(after) != noNetBody {
		t.Errorf("the real file was changed by a save that did not validate:\n%s", after)
	}
	scratchPath := strings.TrimSpace(strings.SplitAfter(err.Error(), "your edit is still at ")[1])
	scratch, readErr := os.ReadFile(scratchPath)
	if readErr != nil {
		t.Fatalf("the scratch copy the error named does not exist: %v", readErr)
	}
	if !strings.Contains(string(scratch), "unclosed") {
		t.Errorf("the scratch copy does not hold the edit:\n%s", scratch)
	}
}

// create refuses a reserved name, so edit has to as well: a rename is the
// other way to reach that name, and two entry points with different rules
// is the shape of a bug. Saving this one would destroy nothing -- the file
// is not the reserved one -- but it would leave a policy under a name
// create cannot produce and brig keeps for its own records.
func TestEditPolicyRefusesARenameToAReservedName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	stubEditor(t, `sed -i.bak 's/^  name: no-net$/  name: attachments/' "$1"`)

	err := editPolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("a rename to the reserved name was saved")
	}
	if !strings.Contains(err.Error(), "reserved") {
		t.Errorf("the error does not say the name is reserved: %v", err)
	}
	// The real file is untouched, and the error says where the edit went.
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(after), "name: no-net") {
		t.Errorf("the file was renamed despite the refusal:\n%s", after)
	}
	if !strings.Contains(err.Error(), "your edit is still at") {
		t.Errorf("the error does not say where the edit was left: %v", err)
	}
}

// A save that renames the policy onto a name a different file already
// declares must be refused: otherwise two files end up claiming one name,
// and nothing says so until the next listing.
func TestEditPolicyRefusesARenameIntoAnotherFilesName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	otherBody := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: staging\nspec:\n  egress:\n    default: allow\n"
	other := writePolicyFile(t, dir, "staging", otherBody)
	stubEditor(t, `sed -i.bak 's/^  name: no-net$/  name: staging/' "$1"`)

	err := editPolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("a rename onto another file's name was accepted")
	}
	if !strings.Contains(err.Error(), "staging") {
		t.Errorf("the error does not name the colliding policy: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != noNetBody {
		t.Errorf("no-net.yaml was changed by a save that was refused:\n%s", after)
	}
	afterOther, readErr := os.ReadFile(other)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(afterOther) != otherBody {
		t.Errorf("staging.yaml was changed by an edit to a different file:\n%s", afterOther)
	}
}

// A rename to a name nothing else uses must still succeed: the check
// above must not mistake this file for a collision with itself.
func TestEditPolicyAllowsARenameToAFreeName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `sed -i.bak 's/^  name: no-net$/  name: totally-new/' "$1"`)

	if err := editPolicy([]string{"no-net"}); err != nil {
		t.Fatalf("a rename to an unused name was refused: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "name: totally-new") {
		t.Errorf("the rename did not save:\n%s", after)
	}
}

// A rename leaves whatever attach bound to the old name pointing at a
// name this file no longer declares -- edit refuses it, the same way rm
// refuses to delete a bound policy outright.
func TestEditPolicyRefusesARenameThatWouldOrphanAnAttachment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	stubEditor(t, `sed -i.bak 's/^  name: no-net$/  name: totally-new/' "$1"`)

	err := editPolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("a rename that would orphan an attachment was accepted")
	}
	if !strings.Contains(err.Error(), "claude-code") {
		t.Errorf("the error does not name what is bound to the old name: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(after), "name: no-net") {
		t.Errorf("the file was renamed despite the refusal:\n%s", after)
	}
}

// --force renames it anyway, leaving the (now dangling) attachment in
// place -- the same trade edit's --force already makes for other checks.
func TestEditPolicyForceRenamesAnAttachedPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	stubEditor(t, `sed -i.bak 's/^  name: no-net$/  name: totally-new/' "$1"`)

	if err := editPolicy([]string{"no-net", "--force"}); err != nil {
		t.Fatalf("--force still refused the rename: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(after), "name: totally-new") {
		t.Errorf("the rename did not save:\n%s", after)
	}
}

// The same refusal applies to a name declared only inline: renaming it
// away leaves the profile's own policy: entry pointing at nothing.
func TestEditPolicyRefusesARenameThatWouldOrphanAnInlineDeclaration(t *testing.T) {
	policyDir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", policyDir)
	writePolicyFile(t, policyDir, "no-net", noNetBody)
	t.Setenv("BRIG_PROFILE_DIR", writeProfile(t, `
name: mytool
image: ghcr.io/brig-sh/mytool:latest
guestHome: /home/mytool
binary: mytool
mem: 1024
cpus: 1
policy: [no-net]
`))
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	stubEditor(t, `sed -i.bak 's/^  name: no-net$/  name: totally-new/' "$1"`)

	err := editPolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("a rename that would orphan an inline declaration was accepted")
	}
	if !strings.Contains(err.Error(), "mytool (inline)") {
		t.Errorf("the error does not say it is declared inline: %v", err)
	}
}

// Renaming to a different name is not the only kind of save -- one that
// keeps the same name (a rule change, a description edit) must not even ask
// whether anything is bound, since the file the binding points at is
// still right here either way.
func TestEditPolicyDoesNotCheckAttachmentsWhenTheNameIsUnchanged(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	stubEditor(t, `sed -i.bak 's/^  description:.*$/  description: updated/' "$1"`)

	if err := editPolicy([]string{"no-net"}); err != nil {
		t.Fatalf("an edit that keeps the same name was refused: %v", err)
	}
}

func TestEditUnknownPolicy(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	err := editPolicy([]string{"ghost"})
	if err == nil || !strings.Contains(err.Error(), "unknown policy") {
		t.Errorf("wrong error for an unknown name: %v", err)
	}
}

func TestRemovePolicyDeletesTheFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)

	if err := removePolicy([]string{"no-net"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the file is still there")
	}
}

// A policy attach has bound to a profile would leave attachments.yaml
// naming a policy that no longer resolves to anything -- rm refuses that,
// unless --force, and removes nothing either way until it decides.
func TestRemovePolicyRefusesOneAttachedToAProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}

	err := removePolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("rm of an attached policy was accepted")
	}
	if !strings.Contains(err.Error(), "bound to") || !strings.Contains(err.Error(), "claude-code") {
		t.Errorf("the error does not say what it is bound to: %v", err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Errorf("the file was removed despite the refusal: %v", statErr)
	}
}

// The same refusal applies to a session-level attach, described the same
// way attach and brig policies already print it.
func TestRemovePolicyRefusesOneAttachedToASession(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code", "-n", "work"}); err != nil {
		t.Fatal(err)
	}

	err := removePolicy([]string{"no-net"})
	if err == nil || !strings.Contains(err.Error(), "claude-code -n work") {
		t.Errorf("wrong error for a session-attached policy: %v", err)
	}
}

// --force removes it anyway, leaving the (now dangling) attachment in
// place: rm's job is the file, not attachments.yaml.
func TestRemovePolicyForceRemovesAnAttachedPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	path := writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}

	if err := removePolicy([]string{"no-net", "--force"}); err != nil {
		t.Fatalf("--force still refused: %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Error("the file is still there")
	}
}

// Deleting the file would leave the profile's own policy: entry pointing
// at nothing, exactly the dangling reference this check exists to
// prevent -- attach never having touched attachments.yaml here changes
// nothing about that.
func TestRemovePolicyRefusesOneDeclaredInline(t *testing.T) {
	policyDir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", policyDir)
	path := writePolicyFile(t, policyDir, "no-net", noNetBody)
	t.Setenv("BRIG_PROFILE_DIR", writeProfile(t, `
name: mytool
image: ghcr.io/brig-sh/mytool:latest
guestHome: /home/mytool
binary: mytool
mem: 1024
cpus: 1
policy: [no-net]
`))
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}

	err := removePolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("rm of an inline-declared policy was accepted")
	}
	if !strings.Contains(err.Error(), "mytool (inline)") {
		t.Errorf("the error does not say it is declared inline: %v", err)
	}
	// detach explicitly refuses to touch an inline entry (see
	// TestDetachRefusesAnInlineDeclaredPolicy), so telling the user to
	// "detach it" here would send them in a circle.
	if strings.Contains(err.Error(), "Detach it") {
		t.Errorf("the error tells the user to detach something detach refuses to touch: %v", err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Errorf("the file was removed despite the refusal: %v", statErr)
	}

	if err := removePolicy([]string{"no-net", "--force"}); err != nil {
		t.Fatalf("--force still refused: %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Error("the file is still there")
	}
}

// A policy that is both declared inline and attached needs both kinds of
// guidance, not just one: "detach it" alone would leave the inline entry
// unmentioned, and vice versa.
func TestRemovePolicyGivesBothKindsOfGuidanceWhenBothApply(t *testing.T) {
	policyDir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", policyDir)
	writePolicyFile(t, policyDir, "no-net", noNetBody)
	t.Setenv("BRIG_PROFILE_DIR", writeProfile(t, `
name: mytool
image: ghcr.io/brig-sh/mytool:latest
guestHome: /home/mytool
binary: mytool
mem: 1024
cpus: 1
policy: [no-net]
`))
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}

	err := removePolicy([]string{"no-net"})
	if err == nil {
		t.Fatal("rm of a policy that is both inline and attached was accepted")
	}
	if !strings.Contains(err.Error(), "Detach it and edit the profile's policy: list") {
		t.Errorf("the error does not give both kinds of guidance: %v", err)
	}
}

func TestRemoveUnknownPolicy(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	err := removePolicy([]string{"ghost"})
	if err == nil || !strings.Contains(err.Error(), "unknown policy") {
		t.Errorf("wrong error for an unknown name: %v", err)
	}
}

// parseNameAndForce takes one name; a second bare word is a mistake worth
// reporting, not a silently ignored extra argument -- the same rule
// create and show already hold rm to now that they share the parser.
func TestRemovePolicyRejectsASecondName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)

	err := removePolicy([]string{"no-net", "staging"})
	if err == nil || !strings.Contains(err.Error(), `takes one name, not "staging"`) {
		t.Errorf("wrong error for a second bare word: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "no-net.yaml")); statErr != nil {
		t.Errorf("the file was removed despite the rejected extra argument: %v", statErr)
	}
}

// rm cannot tell you it is safe to delete something when it cannot read
// the record of what points at it -- unlike listPolicies, which only
// degrades a display, rm without --force refuses outright.
func TestRemovePolicyFailsClosedOnAMalformedAttachmentsFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := os.WriteFile(filepath.Join(dir, "attachments.yaml"),
		[]byte("profiles: [this is not valid: yaml structure"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := removePolicy([]string{"no-net"}); err == nil {
		t.Error("rm proceeded despite a broken attachments.yaml it could not check")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "no-net.yaml")); statErr != nil {
		t.Errorf("the file was removed despite the unreadable attachment record: %v", statErr)
	}

	// --force is the documented way past a check rm cannot perform, the
	// same as it is past a check that ran and refused.
	if err := removePolicy([]string{"no-net", "--force"}); err != nil {
		t.Fatalf("--force still refused: %v", err)
	}
}

// egressEnforced pins brig policy check to a run path that enforces egress
// rules, hull on hvi, for a test about something else. check asks the host's
// runtime otherwise, and refuses the rules on one that cannot enforce them.
func egressEnforced(t *testing.T) {
	t.Helper()
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
		return doctorRuntime{bin: "hull"}, nil
	})
}

// onEachRuntime runs body once on each runtime brig drives on Linux, each
// named by BRIG_RUNTIME and a stub that succeeds at every command. check asks
// the runtime even for a test that is about something else, and left alone
// it asks whatever docker or nerdctl the host running the test has on PATH:
// the result then turns on that host, and hull, the default, is never asked.
// Off Linux the hull stub is read as the macOS hull, which these tests do not
// turn on either.
func onEachRuntime(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	for _, kind := range []string{"nerdctl", "hull"} {
		t.Run(kind, func(t *testing.T) {
			script := "#!/bin/sh\nexit 0\n"
			if kind == "hull" {
				script = hullstub.Linux(script)
			}
			bin := filepath.Join(t.TempDir(), kind)
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_RUNTIME", kind)
			t.Setenv("BRIG_RUNTIME_BIN", bin)
			t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
			body(t)
		})
	}
}

// loadTestProfiles points the profile registry at a fresh, empty directory
// and loads it, so a test sees only the built-ins (claude-code, ubuntu, ...)
// with nothing left over from another test.
func loadTestProfiles(t *testing.T) {
	t.Helper()
	t.Setenv("BRIG_PROFILE_DIR", t.TempDir())
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
}

// "attached" is printed only once the record is on disk. A dir that cannot
// be written would otherwise put success on stdout beside a non-zero exit,
// and a script reading stdout would believe the binding landed.
func TestAttachSaysNothingWhenTheSaveFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a mode-500 directory, so this cannot be reproduced")
	}
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	// Readable, so the policy still loads and every check passes; not
	// writable, so only the Save fails.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)

	out, err := captureStdout(t, func() error {
		return attachPolicy([]string{"no-net", "claude-code"})
	})
	if err == nil {
		t.Fatal("attach reported success with an unwritable policy directory")
	}
	if strings.Contains(out, "attached") {
		t.Errorf("stdout claimed the attach landed while the command failed: %q", out)
	}
}

func TestAttachBindsAPolicyToAProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatalf("attach failed: %v", err)
	}
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Profiles["claude-code"]; len(got) != 1 || got[0] != "no-net" {
		t.Errorf("Profiles[claude-code] = %v, want [no-net]", got)
	}
}

func TestAttachWithNameBindsASessionInstead(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	if err := attachPolicy([]string{"no-net", "claude-code", "-n", "work"}); err != nil {
		t.Fatalf("attach failed: %v", err)
	}
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Sessions["claude-code"]["work"]; len(got) != 1 || got[0] != "no-net" {
		t.Errorf("Sessions[claude-code][work] = %v, want [no-net]", got)
	}
	if len(a.Profiles["claude-code"]) != 0 {
		t.Errorf("Profiles[claude-code] = %v, want none: -n binds the session, not the profile",
			a.Profiles["claude-code"])
	}
}

// claude-code -n work and codex -n work are different sandboxes, so the
// confirmation has to name the profile, not just the session: "attached
// to session work" alone cannot tell the two apart.
func TestAttachWithNameNamesTheProfileInItsConfirmation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	out, err := captureStdout(t, func() error {
		return attachPolicy([]string{"no-net", "claude-code", "-n", "work"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "claude-code -n work") {
		t.Errorf("the confirmation does not name the profile: %q", out)
	}
}

// A session's sandbox and workspace are named from its slug, so a -n value
// Slug would rewrite addresses a session that will never exist under the
// name given: `-n "My Work"` would record "My Work" while `run -n "My
// Work"` starts my-work. Refused rather than rewritten, the same rule
// ParseRef holds the strict agent@label form to, so an attachment stays an
// address instead of one spelling standing in for another.
func TestAttachRefusesASessionNameThatIsNotSlugClean(t *testing.T) {
	for _, c := range []struct{ name, session, wants string }{
		{"needs rewriting", "My Work", "my-work"},
		{"nothing usable", "!!!", "no usable characters"},
		{"another profile's workspace", "desktop", "claude-desktop"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			writePolicyFile(t, dir, "no-net", noNetBody)
			loadTestProfiles(t)

			err := attachPolicy([]string{"no-net", "claude-code", "-n", c.session})
			if err == nil {
				t.Fatalf("attach -n %q was accepted", c.session)
			}
			if !strings.Contains(err.Error(), c.wants) {
				t.Errorf("the error does not say what is wrong or what to type: %v", err)
			}
			// Nothing is written: the refusal happens while parsing, before
			// any record is touched.
			if _, statErr := os.Stat(filepath.Join(dir, "attachments.yaml")); !os.IsNotExist(statErr) {
				t.Errorf("a record was written despite the refusal (stat err = %v)", statErr)
			}
		})
	}
}

// A value that is already slug-clean is what run would start, so it binds.
func TestAttachAcceptsASlugCleanSessionName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	if err := attachPolicy([]string{"no-net", "claude-code", "-n", "my-work"}); err != nil {
		t.Fatalf("a slug-clean session was refused: %v", err)
	}
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Sessions["claude-code"]["my-work"]; len(got) != 1 || got[0] != "no-net" {
		t.Errorf("Sessions[claude-code][my-work] = %v, want [no-net]", got)
	}
}

// The strict rule is attach's alone. detach and check read the record, and
// have to be able to name whatever key is in it -- a hand edit, or an
// earlier build, can put a spelling there that attach would now refuse.
// Holding the readers to the same rule would print a binding in ls that
// nothing could then inspect or remove.
func TestDetachAndCheckAcceptASessionNameAttachWouldRefuse(t *testing.T) {
	onEachRuntime(t, func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("BRIG_POLICY_DIR", dir)
		writePolicyFile(t, dir, "no-net", noNetBody)
		loadTestProfiles(t)
		// Written directly: attach is exactly what will not produce this.
		var a policy.Attachments
		a.AttachToSession("no-net", "claude-code", "My Work")
		if err := a.Save(dir); err != nil {
			t.Fatal(err)
		}

		// The listing names it, so the listing's own spelling has to work.
		listed, err := captureStdout(t, listPolicies)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(listed, "claude-code -n My Work") {
			t.Fatalf("the listing does not name the binding: %q", listed)
		}

		seen, err := captureStdout(t, func() error {
			return checkPolicy([]string{"claude-code", "-n", "My Work"})
		})
		if err != nil {
			t.Fatalf("check could not inspect a recorded binding: %v", err)
		}
		if !strings.Contains(seen, "no-net") {
			t.Errorf("check did not report the recorded binding: %q", seen)
		}

		if err := detachPolicy([]string{"no-net", "claude-code", "-n", "My Work"}); err != nil {
			t.Fatalf("detach could not remove a recorded binding: %v", err)
		}
		after, err := policy.LoadAttachments(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(after.Sessions) != 0 {
			t.Errorf("the binding survived detach: %+v", after.Sessions)
		}
	})
}

// -n given but empty -- a literal `-n ""`, or `-n "$SESSION"` with an
// unset $SESSION -- is not the same as -n omitted. Reading it as omitted
// would silently attach to every run of the profile instead of the one
// session a caller who passed -n at all meant.
func TestAttachRejectsAnEmptySessionName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	err := attachPolicy([]string{"no-net", "claude-code", "-n", ""})
	if err == nil {
		t.Fatal("attach with an empty -n value was accepted")
	}
	a, loadErr := policy.LoadAttachments(dir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if len(a.Profiles) != 0 || len(a.Sessions) != 0 {
		t.Errorf("attach wrote something despite the empty -n being refused: %+v", a)
	}
}

// ubuntu is kind: shell in the built-ins: no agent, so no tool-call surface
// an egress rule could hook into. attach has to refuse before it writes
// anything.
func TestAttachRefusesAShellProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	err := attachPolicy([]string{"no-net", "ubuntu"})
	if err == nil {
		t.Fatal("attach to a shell profile was accepted")
	}
	if !strings.Contains(err.Error(), "shell") {
		t.Errorf("the error does not say why: %v", err)
	}
	a, loadErr := policy.LoadAttachments(dir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if len(a.Profiles) != 0 {
		t.Errorf("attach wrote something despite refusing: %v", a.Profiles)
	}
}

func TestAttachUnknownPolicy(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	loadTestProfiles(t)
	err := attachPolicy([]string{"ghost", "claude-code"})
	if err == nil || !strings.Contains(err.Error(), "unknown policy") {
		t.Errorf("wrong error for an unknown policy: %v", err)
	}
}

func TestAttachUnknownProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	err := attachPolicy([]string{"no-net", "ghost"})
	if err == nil || !strings.Contains(err.Error(), "unknown profile") {
		t.Errorf("wrong error for an unknown profile: %v", err)
	}
	// The listing it points at is the one the help teaches, not the retired
	// `brig profiles`.
	if err != nil && !strings.Contains(err.Error(), "`brig agent ls` lists them") {
		t.Errorf("the unknown-profile message does not point at `brig agent ls`: %v", err)
	}
	// The same "unknown profile" message every other command in this
	// codebase reports via notFoundf, which exitCode reads for exit 3 --
	// a plain fmt.Errorf here would look identical on stderr but exit 1.
	if got := exitCode(err); got != exitNotFound {
		t.Errorf("exitCode = %d, want %d (exitNotFound)", got, exitNotFound)
	}
}

func TestDetachUndoesAnAttach(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	if err := detachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatalf("detach failed: %v", err)
	}
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Profiles) != 0 {
		t.Errorf("Profiles = %v, want none after detach", a.Profiles)
	}
}

// attach resolves a profile alias to its canonical name before writing, so
// the binding lands under the one name every other lookup (including
// detach) agrees on -- not under whatever spelling was typed.
func TestAttachResolvesAnAliasToTheCanonicalProfileName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	if err := attachPolicy([]string{"no-net", "claude"}); err != nil {
		t.Fatalf("attach failed: %v", err)
	}
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Profiles["claude-code"]; len(got) != 1 || got[0] != "no-net" {
		t.Errorf("Profiles[claude-code] = %v, want [no-net]: attach must key by the canonical "+
			"name, not the alias %q", got, "claude")
	}
	if len(a.Profiles["claude"]) != 0 {
		t.Errorf("Profiles[claude] = %v, want none: the alias itself must not become a key",
			a.Profiles["claude"])
	}
}

// detach has to resolve the same alias attach did, or `attach ... claude`
// followed by `detach ... claude` would leave the binding in place.
func TestDetachResolvesAnAliasToMatchWhatAttachStored(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	if err := attachPolicy([]string{"no-net", "claude"}); err != nil {
		t.Fatal(err)
	}
	if err := detachPolicy([]string{"no-net", "claude"}); err != nil {
		t.Fatalf("detach failed: %v", err)
	}
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Profiles) != 0 {
		t.Errorf("Profiles = %v, want none after detach by the same alias attach used", a.Profiles)
	}
}

// Detaching something that was never attached is a no-op, not an error --
// there is nothing to validate against, only a binding to remove if it is
// there.
func TestDetachSomethingNeverAttachedIsANoOp(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	if err := detachPolicy([]string{"ghost", "nowhere"}); err != nil {
		t.Errorf("detaching a name that was never attached failed: %v", err)
	}
}

// A no-op detach must say so, not "detached" -- and must not write
// attachments.yaml, or create the policy directory, over a run that
// changed nothing.
func TestDetachSomethingNeverAttachedSaysSoAndWritesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "policies")
	t.Setenv("BRIG_POLICY_DIR", dir)

	out, err := captureStdout(t, func() error {
		return detachPolicy([]string{"ghost", "nowhere"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "was not attached") {
		t.Errorf("a no-op detach did not say so: %q", out)
	}
	if strings.Contains(out, "detached ") {
		t.Errorf("a no-op detach claimed a removal that did not happen: %q", out)
	}
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		t.Errorf("a no-op detach created the policy directory: %v", statErr)
	}
}

// A policy the profile already declares inline binds every run already --
// attach would only write a redundant entry, one detach could never remove
// (detach refuses to touch a name the inline list declares), so attach has
// to refuse it too, before that entry exists.
func TestAttachRefusesAPolicyAlreadyDeclaredInline(t *testing.T) {
	policyDir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", policyDir)
	writePolicyFile(t, policyDir, "no-net", noNetBody)
	t.Setenv("BRIG_PROFILE_DIR", writeProfile(t, `
name: mytool
image: ghcr.io/brig-sh/mytool:latest
guestHome: /home/mytool
binary: mytool
mem: 1024
cpus: 1
policy: [no-net]
`))
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}

	err := attachPolicy([]string{"no-net", "mytool"})
	if err == nil {
		t.Fatal("attach of an already-inline-declared policy was accepted")
	}
	if !strings.Contains(err.Error(), "inline") {
		t.Errorf("the error does not say the policy is already inline: %v", err)
	}
	a, loadErr := policy.LoadAttachments(policyDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if len(a.Profiles) != 0 {
		t.Errorf("attach wrote something despite refusing: %v", a.Profiles)
	}
}

// A policy a profile declares inline was never attach's to add, so detach
// has to refuse to remove it rather than reporting success over a no-op.
func TestDetachRefusesAnInlineDeclaredPolicy(t *testing.T) {
	policyDir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", policyDir)
	writePolicyFile(t, policyDir, "no-net", noNetBody)
	t.Setenv("BRIG_PROFILE_DIR", writeProfile(t, `
name: mytool
image: ghcr.io/brig-sh/mytool:latest
guestHome: /home/mytool
binary: mytool
mem: 1024
cpus: 1
policy: [no-net]
`))
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}

	err := detachPolicy([]string{"no-net", "mytool"})
	if err == nil {
		t.Fatal("detach of an inline-declared policy was accepted")
	}
	if !strings.Contains(err.Error(), "inline") {
		t.Errorf("the error does not say the policy is inline: %v", err)
	}
}

// -n scopes a detach to one session, a narrower thing than the inline list
// that binds every run -- the inline refusal above must not reach here.
func TestDetachWithNameIgnoresTheInlineRefusal(t *testing.T) {
	policyDir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", policyDir)
	writePolicyFile(t, policyDir, "no-net", noNetBody)
	t.Setenv("BRIG_PROFILE_DIR", writeProfile(t, `
name: mytool
image: ghcr.io/brig-sh/mytool:latest
guestHome: /home/mytool
binary: mytool
mem: 1024
cpus: 1
policy: [no-net]
`))
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}

	if err := detachPolicy([]string{"no-net", "mytool", "-n", "work"}); err != nil {
		t.Errorf("session-scoped detach was refused over an unrelated inline policy: %v", err)
	}
}

// claude-code -n work and codex -n work are different sandboxes
// (brig-claude-code-work vs brig-codex-work), so a session name is only
// unique within its profile. attach/detach must not let one profile's
// "work" session see or remove what is bound to another profile's session
// of the same name.
func TestAttachSessionDoesNotCrossProfiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	writePolicyFile(t, dir, "staging", "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: staging\nspec:\n  egress:\n    default: allow\n")
	loadTestProfiles(t)

	if err := attachPolicy([]string{"no-net", "claude-code", "-n", "work"}); err != nil {
		t.Fatal(err)
	}
	if err := attachPolicy([]string{"staging", "codex", "-n", "work"}); err != nil {
		t.Fatal(err)
	}
	if err := detachPolicy([]string{"staging", "codex", "-n", "work"}); err != nil {
		t.Fatal(err)
	}

	a, err := policy.LoadAttachments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Sessions["claude-code"]["work"]; len(got) != 1 || got[0] != "no-net" {
		t.Errorf("Sessions[claude-code][work] = %v, want [no-net]: codex's session "+
			"was attached to and detached from, claude-code's must be untouched", got)
	}
	if len(a.Sessions["codex"]["work"]) != 0 {
		t.Errorf("Sessions[codex][work] = %v, want none after detach", a.Sessions["codex"]["work"])
	}
}

// parseWords falls back to rewriteFlagError for anything other than an
// unknown flag, the same as nameAndYes and nameAndFile already do, so a
// malformed flag value reads the same way across every brig verb.
func TestParseWordsPolishesAMalformedBoolFlag(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	stubEditor(t, `true`)

	err := editPolicy([]string{"no-net", "--force=oops"})
	if err == nil {
		t.Fatal("a malformed --force value was accepted")
	}
	if !strings.Contains(err.Error(), "takes true or false") {
		t.Errorf("the raw flag-package error leaked through unpolished: %v", err)
	}
}

func TestPolicyCmdDispatch(t *testing.T) {
	if err := policyCmd(nil); err == nil {
		t.Error("no subcommand was accepted")
	}
	if err := policyCmd([]string{"bogus"}); err == nil {
		t.Error("an unknown subcommand was accepted")
	}
}

// Asking for help is not a mistake: `brig policy -h` and a verb's own -h
// both print usage and exit clean, the same translation profileCmd and
// secretCmd already make for flag.ErrHelp.
func TestPolicyCmdPrintsUsageForHelp(t *testing.T) {
	out, err := captureStdout(t, func() error { return policyCmd([]string{"-h"}) })
	if err != nil {
		t.Fatalf("bare -h returned an error: %v", err)
	}
	if !strings.Contains(out, "brig policy --") {
		t.Errorf("bare -h did not print usage: %q", out)
	}

	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	out, err = captureStdout(t, func() error { return policyCmd([]string{"edit", "-h"}) })
	if err != nil {
		t.Fatalf("a verb's own -h returned an error: %v", err)
	}
	if !strings.Contains(out, "brig policy --") {
		t.Errorf("a verb's own -h did not print usage: %q", out)
	}
}

// --force on rm (or on edit's rename check) can leave a name bound with no
// policy behind it -- nothing can enforce what is not there, so check must
// not report it as something that applies and exit 0.
func TestCheckFailsWhenABoundPolicyDoesNotExist(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	if err := removePolicy([]string{"no-net", "--force"}); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
	if err == nil {
		t.Fatal("check accepted a binding to a policy that no longer exists")
	}
	if !strings.Contains(err.Error(), "no-net") || !strings.Contains(err.Error(), "no policy loads under") {
		t.Errorf("the error does not say what is missing: %v", err)
	}
	if !strings.Contains(out, "not loaded") {
		t.Errorf("check did not mark the missing name in its listing: %q", out)
	}
}

// "attached" on its own reads as a rule that is in force everywhere, and
// where it is in force depends on the backend the run lands on. The docs say
// so; so does attach, because the terminal is where someone acts on it.
func TestAttachSaysWhereThePolicyIsEnforced(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)

	// On stderr, where the CLI puts every advisory, so stdout stays the
	// command's answer alone.
	var out string
	note := captureStderr(t, func() {
		var err error
		out, err = captureStdout(t, func() error {
			return attachPolicy([]string{"no-net", "claude-code"})
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(note, policy.EnforcementNote) {
		t.Errorf("attach did not say where the binding is enforced: %q", note)
	}
	if strings.Contains(out, policy.EnforcementNote) {
		t.Errorf("the note went to stdout, where it is not the answer: %q", out)
	}
}

// check is the verb that means "confirm this is in force", and it prints
// the names and exits zero -- the one answer most likely to be read as a
// verdict everywhere, so it carries the same note about where it holds.
func TestCheckSaysWhereThePolicyIsEnforced(t *testing.T) {
	egressEnforced(t)
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}

	// check prints one policy name per line, so the note has to stay off
	// stdout: anything looping over it would read the note as a name.
	var out string
	note := captureStderr(t, func() {
		var err error
		out, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
		if err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(note, policy.EnforcementNote) {
		t.Errorf("check did not say where the binding is enforced: %q", note)
	}
	if strings.TrimSpace(out) != "no-net" {
		t.Errorf("stdout is not just the policy names: %q", out)
	}
}

// Where nothing is bound, or where the answer is already a refusal naming
// what cannot be enforced, the note is noise -- there is nothing to read as
// a verdict in the first place.
func TestCheckOmitsTheNoteWhenThereIsNothingToMisread(t *testing.T) {
	onEachRuntime(t, func(t *testing.T) {
		t.Setenv("BRIG_POLICY_DIR", t.TempDir())
		loadTestProfiles(t)

		nothingBound, err := captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(nothingBound, policy.EnforcementNote) {
			t.Errorf("the note was printed with nothing bound: %q", nothingBound)
		}

		refused, _ := captureStdout(t, func() error { return checkPolicy([]string{"ubuntu"}) })
		if strings.Contains(refused, policy.EnforcementNote) {
			t.Errorf("the note was printed beside a refusal: %q", refused)
		}
	})
}

func TestCheckListsTheEffectivePolicies(t *testing.T) {
	egressEnforced(t)
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if !strings.Contains(out, "no-net") {
		t.Errorf("check did not list the attached policy: %q", out)
	}
}

// -n narrows to one session's effective set -- the profile-level policy
// above must not leak into a check for a profile that never got it, and a
// session-only attach must show up only with -n.
func TestCheckWithNameChecksOnlyThatSession(t *testing.T) {
	egressEnforced(t)
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code", "-n", "work"}); err != nil {
		t.Fatal(err)
	}

	without, err := captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(without, "no policy applies") {
		t.Errorf("check without -n saw the session-only attach: %q", without)
	}

	with, err := captureStdout(t, func() error { return checkPolicy([]string{"claude-code", "-n", "work"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(with, "no-net") {
		t.Errorf("check -n work did not see the session attach: %q", with)
	}
}

// A session is its slug, and that is the key the run looks its rules up under
// (internal/wrap/config.go). check answers about the same key, so every
// spelling of --name that starts session foo gets foo's answer here -- what
// this command reports and what a boot applies are one thing.
func TestCheckFollowsTheSlugTheRunUses(t *testing.T) {
	egressEnforced(t)
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetBody)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code", "-n", "foo"}); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"foo", "Foo", "FOO"} {
		out, err := captureStdout(t, func() error {
			return checkPolicy([]string{"claude-code", "-n", name})
		})
		if err != nil {
			t.Fatalf("check -n %q: %v", name, err)
		}
		if !strings.Contains(out, "no-net") {
			t.Errorf("check -n %q says %q, want the no-net bound to session foo", name, out)
		}
	}

	// The other direction, so the lookup cannot be one that matches too
	// much: a name that slugs to something else carries nothing.
	out, err := captureStdout(t, func() error {
		return checkPolicy([]string{"claude-code", "-n", "Bar"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "no policy applies") {
		t.Errorf("check -n Bar says %q, want nothing: only foo is bound", out)
	}
}

// A key that is not a slug reaches the record only by hand or from an earlier
// build, and no run addresses it. check reports it all the same, because
// `policy ls` prints it and a binding the listing names has to be one
// something can inspect and remove -- and says what it is, rather than
// letting the name read as rules in force.
func TestCheckNamesARecordedRowNoRunReaches(t *testing.T) {
	onEachRuntime(t, func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("BRIG_POLICY_DIR", dir)
		writePolicyFile(t, dir, "no-net", noNetBody)
		loadTestProfiles(t)
		var a policy.Attachments
		a.AttachToSession("no-net", "claude-code", "My Work")
		if err := a.Save(dir); err != nil {
			t.Fatal(err)
		}

		var out string
		warning := captureStderr(t, func() {
			var err error
			out, err = captureStdout(t, func() error {
				return checkPolicy([]string{"claude-code", "-n", "My Work"})
			})
			if err != nil {
				t.Errorf("check could not inspect a recorded binding: %v", err)
			}
		})
		if !strings.Contains(out, "no-net") {
			t.Errorf("check did not report the recorded binding: %q", out)
		}
		if !strings.Contains(warning, "no run reaches") {
			t.Errorf("check did not say the row is unreachable: %q", warning)
		}
		if !strings.Contains(warning, "my-work") {
			t.Errorf("the warning does not name the session a run would start: %q", warning)
		}
	})
}

// A name with no usable character in it slugs to nothing, so no session
// starts from it at all. The warning has to say that, rather than report the
// empty slug as a session a run would reach.
func TestCheckNamesARowUnderAnUnusableName(t *testing.T) {
	onEachRuntime(t, func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("BRIG_POLICY_DIR", dir)
		writePolicyFile(t, dir, "no-net", noNetBody)
		loadTestProfiles(t)
		var a policy.Attachments
		a.AttachToSession("no-net", "claude-code", "!!!")
		if err := a.Save(dir); err != nil {
			t.Fatal(err)
		}

		warning := captureStderr(t, func() {
			if _, err := captureStdout(t, func() error {
				return checkPolicy([]string{"claude-code", "-n", "!!!"})
			}); err != nil {
				t.Errorf("check could not inspect a recorded binding: %v", err)
			}
		})
		if !strings.Contains(warning, "no usable characters") {
			t.Errorf("the warning does not say why nothing reaches the row: %q", warning)
		}
		if strings.Contains(warning, `starts ""`) {
			t.Errorf("the warning names the empty slug as a session: %q", warning)
		}
	})
}

// A row no run reaches cannot fail the command. check's exit status is its
// verdict on what a boot applies, and a key nothing resolves to applies
// nothing -- so a policy that would not load, recorded under such a key, is
// still named in the listing and still leaves the status alone. The contrast
// is TestCheckFailsWhenABoundPolicyDoesNotExist, where the binding is one a
// run really carries and the failure is the point.
func TestCheckDoesNotFailOnAStrayRowThatDoesNotLoad(t *testing.T) {
	onEachRuntime(t, func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("BRIG_POLICY_DIR", dir)
		loadTestProfiles(t)
		// No policy file for it: the name is recorded and loads under nothing.
		var a policy.Attachments
		a.AttachToSession("ghost", "claude-code", "My Work")
		if err := a.Save(dir); err != nil {
			t.Fatal(err)
		}

		var out string
		warning := captureStderr(t, func() {
			var err error
			out, err = captureStdout(t, func() error {
				return checkPolicy([]string{"claude-code", "-n", "My Work"})
			})
			if err != nil {
				t.Errorf("a row no run reaches failed the command: %v", err)
			}
		})
		if !strings.Contains(out, "ghost") {
			t.Errorf("check did not name the recorded row: %q", out)
		}
		if !strings.Contains(warning, "no run reaches") {
			t.Errorf("check did not say the row is unreachable: %q", warning)
		}
	})
}

// The remedy the warning prints is for one row, so with one row it is a line
// to run rather than a template to edit.
func TestTheStrayWarningNamesThePolicyToDetach(t *testing.T) {
	onEachRuntime(t, func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("BRIG_POLICY_DIR", dir)
		writePolicyFile(t, dir, "no-net", noNetBody)
		loadTestProfiles(t)
		var a policy.Attachments
		a.AttachToSession("no-net", "claude-code", "My Work")
		if err := a.Save(dir); err != nil {
			t.Fatal(err)
		}

		warning := captureStderr(t, func() {
			if _, err := captureStdout(t, func() error {
				return checkPolicy([]string{"claude-code", "-n", "My Work"})
			}); err != nil {
				t.Error(err)
			}
		})
		if !strings.Contains(warning, `detach no-net claude-code -n "My Work"`) {
			t.Errorf("the warning does not give the line that removes the row: %q", warning)
		}
		if strings.Contains(warning, "<policy>") {
			t.Errorf("the warning kept the placeholder with one row to name: %q", warning)
		}
	})
}

func TestCheckFailsOnAShellProfile(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	loadTestProfiles(t)

	err := checkPolicy([]string{"ubuntu"})
	if err == nil {
		t.Fatal("check on a shell profile was accepted")
	}
	if !strings.Contains(err.Error(), "shell") {
		t.Errorf("the error does not say why: %v", err)
	}
}

func TestCheckUnknownProfile(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	loadTestProfiles(t)

	err := checkPolicy([]string{"ghost"})
	if err == nil || !strings.Contains(err.Error(), "unknown profile") {
		t.Errorf("wrong error for an unknown profile: %v", err)
	}
	if err != nil && !strings.Contains(err.Error(), "`brig agent ls` lists them") {
		t.Errorf("the unknown-profile message does not point at `brig agent ls`: %v", err)
	}
	if got := exitCode(err); got != exitNotFound {
		t.Errorf("exitCode = %d, want %d (exitNotFound)", got, exitNotFound)
	}
}

func TestCheckRejectsAnEmptySessionName(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	loadTestProfiles(t)

	err := checkPolicy([]string{"claude-code", "-n", ""})
	if err == nil {
		t.Error("check with an empty -n value was accepted")
	}
}

func TestCheckCmdDispatch(t *testing.T) {
	onEachRuntime(t, func(t *testing.T) {
		t.Setenv("BRIG_POLICY_DIR", t.TempDir())
		loadTestProfiles(t)
		if err := policyCmd([]string{"check", "claude-code"}); err != nil {
			t.Errorf("policy check dispatch failed: %v", err)
		}
	})
}

const noNetEnvelope = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: no-net\n" +
	"spec:\n  egress:\n    default: deny\n    allow:\n      - host: api.anthropic.com\n"

const noNetFlat = "apiVersion: brig.sh/v1alpha1\nname: no-net\ndesc: nothing outbound\n" +
	"egress:\n  default: deny\n  allow:\n    - host: api.anthropic.com\n"

// v0.7.0 removed the flat form. A bound policy written in it does not load,
// so check names the file with the refusal and fails, as for any policy that
// did not load.
func TestCheckRefusesAFlatPolicy(t *testing.T) {
	egressEnforced(t)
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "no-net", noNetEnvelope)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	writePolicyFile(t, dir, "no-net", noNetFlat)
	var err error
	stderr := captureStderr(t, func() {
		_, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
	})
	if err == nil || !strings.Contains(err.Error(), "no-net") {
		t.Errorf("check of a flat policy: err = %v, want it to name no-net as not loaded", err)
	}
	for _, want := range []string{"no-net.yaml", "was removed in v0.7.0", "`kind: Policy` with `metadata:` and `spec:`"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not say %q:\n%s", want, stderr)
		}
	}
}

// create writes the envelope.
func TestCreatePolicyWritesTheEnvelope(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	stubEditor(t, `true`)
	if err := createPolicy([]string{"no-net"}); err != nil {
		t.Fatal(err)
	}
	entries, err := policy.LoadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := entries["no-net"]
	if !ok {
		t.Fatalf("the starter did not load: %v", entries)
	}
	blob, err := os.ReadFile(e.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "kind: Policy") {
		t.Errorf("the starter is not an envelope:\n%s", blob)
	}
}

// The migration page quotes the refusal of a flat document as brig prints it.
func TestMigrationQuotesTheFlatPolicyRefusal(t *testing.T) {
	blob, err := os.ReadFile(filepath.Join("..", "..", "docs", "migration.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, perr := policy.Parse([]byte(noNetFlat))
	if perr == nil {
		t.Fatal("a flat document parsed")
	}
	if !strings.Contains(string(blob), perr.Error()) {
		t.Errorf("docs/migration.md does not quote the refusal:\n%s", perr)
	}
}

// copyExample puts one of the spec's example policies into dir.
func copyExample(t *testing.T, dir, name string) {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join("..", "..", "api", "policy", "v1alpha1", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), blob, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestShowPolicyPrintsAPreset(t *testing.T) {
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	out, err := captureStdout(t, func() error { return showPolicy([]string{"--preset", "claude-code"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "anthropic-oauth", "https://api.anthropic.com",
		"oauth-2025-04-20", "mode: endpoint"} {
		if !strings.Contains(out, want) {
			t.Errorf("show --preset claude-code does not print %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ANTHROPIC_AUTH_TOKEN") {
		t.Errorf("the claude-code preset still sets ANTHROPIC_AUTH_TOKEN:\n%s", out)
	}
	if !strings.Contains(out, "modes:\n- endpoint\n") {
		t.Errorf("show --preset claude-code does not print its modes:\n%s", out)
	}

	out, err = captureStdout(t, func() error { return showPolicy([]string{"--preset", "github-token", "--json"}) })
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("show --preset --json did not print JSON: %v\n%s", err, out)
	}
	if decoded["upstream"] != "https://github.com" || fmt.Sprint(decoded["modes"]) != "[endpoint]" {
		t.Errorf("show --preset github-token --json = %v", decoded)
	}

	for _, args := range [][]string{
		{"--preset", "openai"},
		{"--preset", ""},
		{"no-net", "--preset", "claude-code"},
	} {
		if err := showPolicy(args); err == nil {
			t.Errorf("policy show %q was accepted", args)
		}
	}
}

func TestShowPolicyExpandsPresets(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	copyExample(t, dir, "example3-github-brig-sh.yaml")
	out, err := captureStdout(t, func() error { return showPolicy([]string{"github-brig-sh"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"upstream: https://github.com", "username: x-access-token",
		"- Authorization", "brig-sh/*"} {
		if !strings.Contains(out, want) {
			t.Errorf("show does not print %q from the expanded preset:\n%s", want, out)
		}
	}
}

// Example 5 of the spec: two policies on one profile. The routes of both
// apply, and a run with a route gets a network of its own. The rows and the
// plan go to stderr, so stdout stays one policy name per line.
func TestCheckListsRoutesAndPosture(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
		return routingRuntime{doctorRuntime{bin: "hull"}, nil}, nil
	})
	copyExample(t, dir, "example1-claude-only.yaml")
	copyExample(t, dir, "example3-github-brig-sh.yaml")
	loadTestProfiles(t)
	for _, name := range []string{"claude-only", "github-brig-sh"} {
		if err := attachPolicy([]string{name, "claude-code"}); err != nil {
			t.Fatal(err)
		}
	}
	var out string
	stderr := captureStderr(t, func() {
		var err error
		out, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
		if err != nil {
			t.Fatal(err)
		}
	})
	if out != "claude-only\ngithub-brig-sh\n" {
		t.Errorf("stdout is not one policy name per line:\n%s", out)
	}
	rows := ""
	for _, rec := range runtime.ModeRecords(v1alpha1.ModeEndpoint) {
		rows += "    " + rec.Path.String() + "  " + rec.Line() + "\n"
	}
	want := "  route anthropic  preset claude-code  mode endpoint\n" + rows +
		"  route github  preset github-token  mode endpoint\n" +
		"    allow  repos brig-sh/*\n" + rows +
		"posture: isolated\n"
	if !strings.HasPrefix(stderr, want) {
		t.Errorf("stderr printed:\n%s\nwant it to start with:\n%s", stderr, want)
	}
	for _, want := range []string{
		"    hull on hvi  enforced: " + runtime.EndpointHviWhy + "; transport: brig.internal\n",
		"    nerdctl on io.containerd.urunc.v2  enforced: " + runtime.EndpointNerdctlWhy + "; transport: brig.internal\n",
		"    hull on vz  cannot enforce: vz takes its network from vmnet",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not carry %q:\n%s", want, stderr)
		}
	}
}

// A route with inject.tls gets a tls row naming its secrets, between the
// route line and the run-path rows; a route without one gets none.
func TestCheckPrintsATLSRow(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
		return routingRuntime{doctorRuntime{bin: "hull"}, nil}, nil
	})
	copyExample(t, dir, "example1-claude-only.yaml")
	copyExample(t, dir, "example8-inventory-mtls.yaml")
	loadTestProfiles(t)
	for _, name := range []string{"claude-only", "inventory-mtls"} {
		if err := attachPolicy([]string{name, "claude-code"}); err != nil {
			t.Fatal(err)
		}
	}
	var out string
	stderr := captureStderr(t, func() {
		var err error
		out, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
		if err != nil {
			t.Fatal(err)
		}
	})
	if out != "claude-only\ninventory-mtls\n" {
		t.Errorf("stdout is not one policy name per line:\n%s", out)
	}
	want := "  route inventory  preset (none)  mode endpoint\n" +
		"    tls  clientCertificate inventory-client  ca example-root-ca\n"
	if !strings.Contains(stderr, want) {
		t.Errorf("stderr does not carry %q:\n%s", want, stderr)
	}
	if n := strings.Count(stderr, "    tls  "); n != 1 {
		t.Errorf("stderr has %d tls rows, want 1 (anthropic has none):\n%s", n, stderr)
	}
}

// routingRuntime is hull that routes brig.internal, and probes with err.
type routingRuntime struct {
	doctorRuntime
	err error
}

func (routingRuntime) BrigInternalAddr(string) (netip.Addr, error) {
	return netip.MustParseAddr("198.18.1.1"), nil
}

func (r routingRuntime) ProbeBrigInternal() error { return r.err }

// An endpoint route its run path cannot serve is refused at check, before a
// run is tried: hull on vz, and hull on hvi whose gateway takes no --divert.
// No posture is planned for a run that cannot happen.
func TestCheckRefusesAnEndpointRouteItCannotServe(t *testing.T) {
	for _, c := range []struct{ name, hv, want string }{
		{"vz", "vz", "vz takes its network from vmnet"},
		{"an old hull", "hvi", "has no --divert"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_HYPERVISOR", c.hv)
			stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
				return routingRuntime{doctorRuntime{bin: "hull"}, errors.New("`network-gateway` of hull has no --divert")}, nil
			})
			copyExample(t, dir, "example1-claude-only.yaml")
			loadTestProfiles(t)
			if err := attachPolicy([]string{"claude-only", "claude-code"}); err != nil {
				t.Fatal(err)
			}
			var err error
			stderr := captureStderr(t, func() {
				_, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
			})
			if err == nil || !strings.Contains(err.Error(), "claude-only (route anthropic) declares a route in mode endpoint") ||
				!strings.Contains(err.Error(), c.want) {
				t.Errorf("check = %v, want a refusal saying %q", err, c.want)
			}
			if strings.Contains(stderr, "posture:") {
				t.Errorf("check planned a posture for a run it refuses:\n%s", stderr)
			}
		})
	}
}

// claudeRelay is a policy with one route in mode relay.
const claudeRelay = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-relay
spec:
  routes:
    - name: anthropic
      preset: claude-code
      mode: relay
      credential:
        secretRef: { name: claude-credentials }
`

// A route in a mode this build does not serve attaches and lists like any
// other, and check refuses it before a run is tried, naming the mode. No
// posture is planned for a run that cannot happen.
func TestCheckRefusesARouteInAModeNotInThisBuild(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
		return routingRuntime{doctorRuntime{bin: "hull"}, nil}, nil
	})
	writePolicyFile(t, dir, "claude-relay", claudeRelay)
	loadTestProfiles(t)
	if err := attachPolicy([]string{"claude-relay", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	var out string
	var err error
	stderr := captureStderr(t, func() {
		out, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
	})
	for _, want := range []string{"claude-relay (route anthropic) declares a route in mode relay",
		"route mode relay is not part of this build of brig", "Use mode: endpoint"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if out != "claude-relay\n" {
		t.Errorf("stdout is not one policy name per line: %q", out)
	}
	if !strings.Contains(stderr, "  route anthropic  preset claude-code  mode relay\n") || strings.Contains(stderr, "posture:") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestCheckRefusesTwoPoliciesWithOneRoute(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	copyExample(t, dir, "example1-claude-only.yaml")
	copyExample(t, dir, "example2-claude-api-key.yaml")
	loadTestProfiles(t)
	for _, name := range []string{"claude-only", "claude-api-key"} {
		if err := attachPolicy([]string{name, "claude-code"}); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	stderr := captureStderr(t, func() {
		_, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
	})
	if err == nil || !strings.Contains(err.Error(), "route anthropic is declared by both") {
		t.Errorf("check = %v, want the duplicate route refused", err)
	}
	if strings.Contains(stderr, "posture:") {
		t.Errorf("check printed a plan for policies that cannot apply together:\n%s", stderr)
	}
}

// show prints a policy with its presets expanded, and that output is a policy
// brig reads back. credential.lifecycle is the one field a document cannot
// name, so show says it in a comment.
func TestShowPolicyOutputParsesBack(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	for _, name := range []string{"example1-claude-only.yaml", "example3-github-brig-sh.yaml",
		"example4-inventory-api.yaml", "example8-inventory-mtls.yaml"} {
		copyExample(t, dir, name)
	}
	for _, name := range []string{"claude-only", "github-brig-sh", "inventory-api", "inventory-mtls"} {
		for _, asJSON := range []bool{false, true} {
			args := []string{name}
			if asJSON {
				args = append(args, "--json")
			}
			out, err := captureStdout(t, func() error { return showPolicy(args) })
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "lifecycle: anthropic-oauth\n") || strings.Contains(out, `"lifecycle"`) {
				t.Errorf("show %v prints credential.lifecycle as a field:\n%s", args, out)
			}
			reparsed, err := policy.Parse([]byte(out))
			if err != nil {
				t.Fatalf("show %v does not parse back: %v\n%s", args, err, out)
			}
			entries, err := policy.LoadAll(dir)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := policy.Expand(entries[name].Policy)
			got, _ := policy.Expand(reparsed)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("show %v parses back to another policy:\n got %+v\nwant %+v", args, got, want)
			}
		}
	}
	out, err := captureStdout(t, func() error { return showPolicy([]string{"claude-only"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "      # lifecycle: anthropic-oauth, set by preset claude-code\n") {
		t.Errorf("show does not say where the lifecycle comes from:\n%s", out)
	}
}

// A metadata value can hold a line that reads like a route. show still puts
// the lifecycle comment under the route, and leaves the value as it was.
func TestShowPolicyCommentsTheRouteNotLookalikeMetadata(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	const note = "first line\n- credential:\n  - credential:\nlast line"
	doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: claude-only\n" +
		"  annotations:\n    note: \"first line\\n- credential:\\n  - credential:\\nlast line\"\n" +
		"spec:\n  routes:\n    - name: anthropic\n      preset: claude-code\n" +
		"      credential:\n        secretRef: { name: claude-credentials }\n"
	if err := os.WriteFile(filepath.Join(dir, "claude-only.yaml"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error { return showPolicy([]string{"claude-only"}) })
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "# lifecycle:"); n != 1 {
		t.Fatalf("show printed %d lifecycle comments, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "  - credential:\n      # lifecycle: anthropic-oauth, set by preset claude-code\n") {
		t.Errorf("the lifecycle comment is not under the route:\n%s", out)
	}
	reparsed, err := policy.Parse([]byte(out))
	if err != nil {
		t.Fatalf("show does not parse back: %v\n%s", err, out)
	}
	if got := reparsed.Metadata.Annotations["note"]; got != note {
		t.Errorf("annotation round trip = %q, want %q", got, note)
	}
}

// A server with a preset may not set url or inject, so show leaves out what
// the preset fills in. Printed in full, the output is a policy brig refuses
// to load.
func TestShowPolicyOutputWithAnMCPPresetLoadsBack(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "mcp", mcpCheckBody)
	entries, err := policy.LoadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	want, err := policy.Expand(entries["mcp"].Policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, asJSON := range []bool{false, true} {
		args := []string{"mcp"}
		if asJSON {
			args = append(args, "--json")
		}
		out, err := captureStdout(t, func() error { return showPolicy(args) })
		if err != nil {
			t.Fatal(err)
		}
		back := t.TempDir()
		if err := os.WriteFile(filepath.Join(back, "mcp.yaml"), []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		loaded, err := policy.LoadAll(back)
		if err != nil {
			t.Fatalf("show %v does not load back: %v\n%s", args, err, out)
		}
		got, err := policy.Expand(loaded["mcp"].Policy)
		if err != nil {
			t.Fatalf("show %v does not expand back: %v\n%s", args, err, out)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("show %v loads back as another policy:\n got %+v\nwant %+v", args, got, want)
		}
	}
}

// githubAPIPolicy writes the github-api route as a policy does: a preset and
// no mode, which the preset file supplies.
func githubAPIPolicy() policy.Policy {
	var p policy.Policy
	p.Metadata.Name = "gh"
	p.Spec.Routes = []v1alpha1.Route{{Name: "github-api", Preset: "github-api"}}
	return p
}

// A route that names a preset and no mode prints the preset's mode, not the
// endpoint default, so check agrees with show and the run.
func TestPolicyCheckPrintsThePresetsMode(t *testing.T) {
	stderr := captureStderr(t, func() { printRoutes(githubAPIPolicy()) })
	want := "  route github-api  preset github-api  mode host\n"
	for _, rec := range runtime.ModeRecords(v1alpha1.ModeHost) {
		want += "    " + rec.Path.String() + "  " + rec.Line() + "\n"
	}
	if stderr != want {
		t.Errorf("stderr printed:\n%s\nwant:\n%s", stderr, want)
	}
}

func TestRouteModesGroupsAPresetRouteByItsMode(t *testing.T) {
	_, byMode := routeModes([]policy.Policy{githubAPIPolicy()})
	if got := byMode[v1alpha1.ModeHost]; len(got) != 1 || got[0] != "gh (route github-api)" {
		t.Errorf("host routes = %v, want [gh (route github-api)]", got)
	}
	if got := byMode[v1alpha1.ModeEndpoint]; len(got) != 0 {
		t.Errorf("endpoint routes = %v, want none", got)
	}
}

// check prints a route's request.allow, so the rules a run enforces show
// without brig policy show, one row for each of its rules. A GraphQL list
// that is left out allows nothing, and the row says so rather than leave it
// out.
func TestPolicyCheckPrintsRequestAllow(t *testing.T) {
	var p policy.Policy
	p.Metadata.Name = "gh"
	p.Spec.Routes = []v1alpha1.Route{
		{Name: "github-api", Preset: "github-api", Request: &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{
			Paths:   []string{"/api/v3/repos/brig-sh/*", "/api/graphql"},
			GraphQL: &v1alpha1.GraphQLAllow{Queries: []string{"repository"}, Repos: []string{"brig-sh/brig"}},
		}}},
		{Name: "github", Preset: "github-token", Request: &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{
			Methods: []string{"GET", "POST"}, Repos: []string{"brig-sh/*"},
		}}},
		{Name: "gcp", Preset: "gcp", Services: []v1alpha1.Service{
			{Name: "storage", Request: &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{Methods: []string{"GET"}}}},
			{Name: "bigquery"},
			{Name: "compute", Request: &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{Rules: []v1alpha1.AllowRule{
				{Methods: []string{"GET"}, Paths: []string{"/compute/v1/projects/*/zones/*/instances"}},
				{Methods: []string{"POST"}, Paths: []string{"/compute/v1/projects/*/zones/*/instances/*/stop"}},
			}}}},
		}},
	}
	stderr := captureStderr(t, func() { printRoutes(p) })
	if strings.Contains(stderr, "bigquery") {
		t.Errorf("a service without rules got a row:\n%s", stderr)
	}
	for _, want := range []string{
		"  route github-api  preset github-api  mode host\n" +
			"    allow  paths /api/v3/repos/brig-sh/*,/api/graphql\n" +
			"    allow graphql  queries repository  mutations (none)  repos brig-sh/brig\n",
		"  route github  preset github-token  mode endpoint\n" +
			"    allow  methods GET,POST  repos brig-sh/*\n",
		"  route gcp  preset gcp  mode endpoint\n" +
			"    service storage  allow  methods GET\n",
		"    service compute  allow rule  methods GET  paths /compute/v1/projects/*/zones/*/instances\n" +
			"    service compute  allow rule  methods POST  paths /compute/v1/projects/*/zones/*/instances/*/stop\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks\n%s\nin:\n%s", want, stderr)
		}
	}
}

// kindRuntime is a runtime of any kind, for a run path check reads by kind.
type kindRuntime struct {
	doctorRuntime
	kind string
}

func (r kindRuntime) Kind() string { return r.kind }

// Negative: check refuses an egress-only policy on a run path that cannot
// enforce it, with the exit status the run refuses it with. It printed its
// general note and exited 0, and brig run then exited 7. A path that enforces
// the rules passes, and so does an offline run, which reaches no network.
func TestCheckRefusesEgressTheRunCannotEnforce(t *testing.T) {
	for _, c := range []struct {
		name, kind, hv, network, want string
	}{
		{"hull on vz", "hull", "vz", "", "vz takes its network from vmnet"},
		{"hull on qemu", "hull", "qemu", "", "qemu takes its network from vmnet"},
		{"docker", "docker", "", "", "does not filter docker's"},
		{"nerdctl", "nerdctl", "", "", ""},
		{"hull on hvi", "hull", "hvi", "", ""},
		{"offline on vz", "hull", "vz", "offline", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_HYPERVISOR", c.hv)
			t.Setenv("BRIG_NETWORK", c.network)
			stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
				return kindRuntime{doctorRuntime{bin: c.kind}, c.kind}, nil
			})
			writePolicyFile(t, dir, "no-net", noNetBody)
			loadTestProfiles(t)
			if err := attachPolicy([]string{"no-net", "claude-code"}); err != nil {
				t.Fatal(err)
			}
			var err error
			captureStderr(t, func() {
				_, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
			})
			if c.want == "" {
				if err != nil {
					t.Fatalf("check refused a path that enforces the rules: %v", err)
				}
				return
			}
			if exitCode(err) != exitCapability || !strings.Contains(err.Error(), c.want) {
				t.Errorf("check = %v (exit %d), want exit %d saying %q",
					err, exitCode(err), exitCapability, c.want)
			}
		})
	}
}

// The starter's first line points an editor at the policy schema, and the
// path after the ref is a file in this repository: a schema that moved
// would leave every starter pointing an editor at nothing.
func TestCreatePolicyWritesTheSchemaModeline(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	stubEditor(t, `true`)
	if err := createPolicy([]string{"no-net"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "no-net.yaml")
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(blob), "\n")
	if want := "# yaml-language-server: $schema=" + starterPolicySchemaURL(buildinfo.Read().Version); first != want {
		t.Errorf("first line %q, want %q", first, want)
	}
	if _, err := readPolicyFile(path); err != nil {
		t.Errorf("the starter does not parse and validate: %v", err)
	}
	if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(policySchemaURLPath))); err != nil {
		t.Errorf("the schema the starter names is not in the repository: %v", err)
	}
}

// A release points an editor at the policy schema of its own tag, as it does
// for the Brigfile schema, so the editor checks a policy against the fields
// that binary reads. Every other build names main.
func TestThePolicySchemaURLIsTheReleasesOwn(t *testing.T) {
	for version, want := range map[string]string{
		"v0.6.0": "https://raw.githubusercontent.com/brig-sh/brig/v0.6.0/api/policy/v1alpha1/policy.schema.json",
		"dev":    "https://raw.githubusercontent.com/brig-sh/brig/main/api/policy/v1alpha1/policy.schema.json",
		"":       "https://raw.githubusercontent.com/brig-sh/brig/main/api/policy/v1alpha1/policy.schema.json",
	} {
		if got := starterPolicySchemaURL(version); got != want {
			t.Errorf("starterPolicySchemaURL(%q) = %q, want %q", version, got, want)
		}
	}
}

// Each release carries the policy schema as an asset, beside the Brigfile
// schema, so an editor setting can name the newest release's copy.
func TestEveryReleaseCarriesThePolicySchema(t *testing.T) {
	release, err := os.ReadFile(filepath.Join("..", "..", ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(release), "\nrelease:\n")
	if !ok {
		t.Fatal(".goreleaser.yaml has no release section")
	}
	section, _, _ := strings.Cut(after, "\n\n")
	if want := "    - glob: ." + policySchemaURLPath + "\n"; !strings.Contains(section+"\n", want) {
		t.Errorf("the release section of .goreleaser.yaml does not publish the policy schema:\n%s", section)
	}
}

const mcpCheckBody = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: mcp\nspec:\n  mcp:\n" +
	"    - name: nofire\n      preset: nofire\n      credential:\n        secretRef:\n          name: tok\n" +
	"      tools:\n        allow: [a, b]\n" +
	"    - name: wide\n      transport: http\n      url: https://mcp.example.com/mcp\n" +
	"      credential:\n        secretRef:\n          name: tok2\n" +
	"      inject:\n        headers:\n          set:\n            - name: X-Key\n              value: \"{value}\"\n" +
	"      tools:\n        allow: [\"*\"]\n"

// A policy that grants an MCP server is read before a run, so check says where
// each server goes, which of your secrets it sends there, and which tools it
// allows; a wildcard gets a warning, because it admits tools the author never
// saw.
func TestPolicyCheckPrintsMCP(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "mcp", mcpCheckBody)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
		return routingRuntime{doctorRuntime{bin: "hull"}, nil}, nil
	})
	loadTestProfiles(t)
	if err := attachPolicy([]string{"mcp", "claude-code"}); err != nil {
		t.Fatal(err)
	}
	var out string
	note := captureStderr(t, func() {
		var err error
		out, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
		if err != nil {
			t.Fatal(err)
		}
	})
	if strings.TrimSpace(out) != "mcp" {
		t.Errorf("stdout is not just the policy names: %q", out)
	}
	for _, want := range []string{
		"mcp nofire  https://mcp.nofire.ai/mcp  secret tok  tools: a, b",
		"mcp wide  https://mcp.example.com/mcp  secret tok2  tools: all (*)",
		"warning: mcp wide allows every tool",
		"posture: isolated",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("check output lacks %q:\n%s", want, note)
		}
	}
}

// check refuses MCP servers that a run refuses before boot: for an agent brig
// does not point at them, and on a run path that cannot route brig.internal.
// Before, check printed the servers and exited 0. No posture is planned for a
// run that cannot happen.
func TestCheckRefusesMCPServersTheRunRefuses(t *testing.T) {
	noRuntime := func(runtime.Preference) (runtime.Runtime, error) { return nil, errors.New("no runtime") }
	routing := func(probe error) func(runtime.Preference) (runtime.Runtime, error) {
		return func(runtime.Preference) (runtime.Runtime, error) {
			return routingRuntime{doctorRuntime{bin: "hull"}, probe}, nil
		}
	}
	for _, c := range []struct {
		name, agent, network string
		detect               func(runtime.Preference) (runtime.Runtime, error)
		want                 []string
	}{
		{"another agent", "codex", "", noRuntime,
			[]string{"brig refuses the run of codex before boot", "brig serves only to claude-code"}},
		{"a run path that cannot route brig.internal", "claude-code", "", routing(errors.New("`network-gateway` of hull has no --divert")),
			[]string{"brig refuses the run of claude-code before boot", "each MCP server of policy mcp (mcp nofire, wide)", "has no --divert"}},
		{"an offline run", "claude-code", "offline", routing(nil),
			[]string{"brig refuses the run of claude-code before boot", "an offline run cannot reach"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_HYPERVISOR", "hvi")
			if c.network != "" {
				t.Setenv("BRIG_NETWORK", c.network)
			}
			stubDetectRuntimeFor(t, c.detect)
			writePolicyFile(t, dir, "mcp", mcpCheckBody)
			loadTestProfiles(t)
			if err := attachPolicy([]string{"mcp", c.agent}); err != nil {
				t.Fatal(err)
			}
			var err error
			stderr := captureStderr(t, func() {
				_, err = captureStdout(t, func() error { return checkPolicy([]string{c.agent}) })
			})
			for _, want := range c.want {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("check = %v, want a refusal saying %q", err, want)
				}
			}
			if strings.Contains(stderr, "posture:") {
				t.Errorf("check planned a posture for a run it refuses:\n%s", stderr)
			}
		})
	}
}

// A preset server with no credential is refused by a run unless the build's
// MCPCredential hook supplies one. check cannot ask the hook, so it refuses
// the server only in a build without one, and passes it in a build with one.
func TestCheckLeavesAPresetWithNoCredentialToTheBuildHook(t *testing.T) {
	const body = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: nofire\nspec:\n  mcp:\n" +
		"    - name: nofire\n      preset: nofire\n      tools:\n        allow: [a]\n"
	for _, c := range []struct {
		name   string
		hook   wrap.MCPCredential
		refuse bool
	}{
		{"a build without a hook", nil, true},
		{"a build with a hook", func(context.Context, wrap.MCPCredentialRun) (wrap.MCPCredentials, error) {
			return wrap.MCPCredentials{}, nil
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_POLICY_DIR", dir)
			t.Setenv("BRIG_HYPERVISOR", "hvi")
			stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
				return routingRuntime{doctorRuntime{bin: "hull"}, nil}, nil
			})
			prev := mcpCredentialHook
			mcpCredentialHook = c.hook
			t.Cleanup(func() { mcpCredentialHook = prev })
			writePolicyFile(t, dir, "nofire", body)
			loadTestProfiles(t)
			if err := attachPolicy([]string{"nofire", "claude-code"}); err != nil {
				t.Fatal(err)
			}
			var err error
			captureStderr(t, func() {
				_, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
			})
			switch {
			case c.refuse && (err == nil || !strings.Contains(err.Error(), "names no credential")):
				t.Errorf("check = %v, want the no-credential refusal", err)
			case !c.refuse && err != nil:
				t.Errorf("check = %v, want a pass: the hook may supply the credential", err)
			}
		})
	}
}

// Each policy loads alone, so a server name that two bound policies share is
// only visible to check when it looks at them together, as a run does.
func TestPolicyCheckRefusesAnMCPClashBetweenPolicies(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "mcp-one", strings.Replace(mcpCheckBody, "name: mcp\n", "name: mcp-one\n", 1))
	writePolicyFile(t, dir, "mcp-two", strings.Replace(mcpCheckBody, "name: mcp\n", "name: mcp-two\n", 1))
	loadTestProfiles(t)
	for _, name := range []string{"mcp-one", "mcp-two"} {
		if err := attachPolicy([]string{name, "claude-code"}); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	captureStderr(t, func() {
		_, err = captureStdout(t, func() error { return checkPolicy([]string{"claude-code"}) })
	})
	if err == nil {
		t.Fatal("check accepted two policies that declare the same MCP server")
	}
	for _, want := range []string{"mcp-one", "mcp-two", "nofire"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not name %q: %v", want, err)
		}
	}
}

const renderDenyBody = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: web_only
spec:
  egress:
    default: deny
    allow:
      - host: api.example.com
      - cidr: 10.0.0.0/8
`

func writeRenderFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// render-cilium prints a CiliumNetworkPolicy and honors every flag, with the
// flags on either side of the file.
func TestRenderCiliumPrintsTheObject(t *testing.T) {
	path := writeRenderFile(t, strings.Replace(renderDenyBody, "web_only", "web-only", 1))
	out, err := captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--namespace", "agents",
			"--selector", "app=claude", "--selector", "tier=agent", "--pod-identity"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"apiVersion: cilium.io/v2", "kind: CiliumNetworkPolicy",
		"name: web-only", "namespace: agents",
		"app: claude", "tier: agent",
		"matchName: api.example.com", "169.254.170.23/32", "enableDefaultDeny",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	out, err = captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", "--name", "custom", path})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "name: custom") || strings.Contains(out, "169.254.170.23") {
		t.Errorf("--name or the pod identity default is wrong:\n%s", out)
	}
}

// A policy whose name is not a Kubernetes name is refused unless --name gives
// one.
func TestRenderCiliumRefusesAnUnusableName(t *testing.T) {
	path := writeRenderFile(t, renderDenyBody)
	if _, err := captureStdout(t, func() error { return policyCmd([]string{"render-cilium", path}) }); err == nil {
		t.Error("an underscore name rendered")
	}
	if _, err := captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--name", "web-only"})
	}); err != nil {
		t.Errorf("--name did not rescue the name: %v", err)
	}
}

// A usage mistake fails before any output.
func TestRenderCiliumUsageErrors(t *testing.T) {
	path := writeRenderFile(t, renderDenyBody)
	for name, args := range map[string][]string{
		"no file":      {"render-cilium"},
		"two files":    {"render-cilium", path, path},
		"bad selector": {"render-cilium", path, "--selector", "app"},
		"no key":       {"render-cilium", path, "--selector", "=x"},
		"unknown flag": {"render-cilium", path, "--bogus"},
		"missing file": {"render-cilium", filepath.Join(t.TempDir(), "none.yaml")},
		// Negative: these rendered and exited 0.
		"bad broker address": {"render-cilium", path, "--name", "x", "--broker-address", "not-an-address"},
		"bad namespace":      {"render-cilium", path, "--name", "x", "--namespace", "Agents_1"},
		"glob search domain": {"render-cilium", path, "--name", "x", "--dns-search", "*.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return policyCmd(args) })
			if err == nil {
				t.Fatalf("no error, output:\n%s", out)
			}
			if out != "" {
				t.Errorf("printed before failing: %q", out)
			}
		})
	}
}

// A refused rule reaches the caller with its error.
func TestRenderCiliumRefusesAGlobCiliumCannotExpress(t *testing.T) {
	path := writeRenderFile(t, strings.Replace(renderDenyBody, "api.example.com", "a?.example.com", 1))
	_, err := captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--name", "x"})
	})
	if err == nil || !strings.Contains(err.Error(), "a?.example.com") {
		t.Errorf("error does not name the rule: %v", err)
	}
}

// A flag value Kubernetes or Cilium would not take is a usage mistake.
func TestRenderCiliumRefusesABadFlagValueAsUsage(t *testing.T) {
	path := writeRenderFile(t, renderDenyBody)
	for _, args := range [][]string{
		{"render-cilium", path, "--name", "x", "--broker-address", "not-an-address"},
		{"render-cilium", path, "--name", "x", "--namespace", "Agents"},
	} {
		_, err := captureStdout(t, func() error { return policyCmd(args) })
		var ue *usageError
		if !errors.As(err, &ue) {
			t.Errorf("%q: err = %v, want a usage error", args, err)
		}
	}
}

// --dns-search and --broker-address reach the rendered object.
func TestRenderCiliumHonorsTheDNSAndBrokerFlags(t *testing.T) {
	path := writeRenderFile(t, renderDenyBody)
	out, err := captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--name", "x",
			"--dns-search", "us-west-2.compute.internal", "--dns-search", "corp.example",
			"--broker-address", "169.254.171.9"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"'*.us-west-2.compute.internal'", "'*.corp.example'", "'*.cluster.local'"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "matchPattern: '*'\n") {
		t.Errorf("a deny default answers every lookup:\n%s", out)
	}
}

// brig policy --help names every render-cilium flag.
func TestPolicyHelpNamesEveryRenderCiliumFlag(t *testing.T) {
	for _, flag := range []string{"--name", "--namespace", "--selector", "--pod-identity",
		"--cluster", "--broker-address", "--dns-search", "--cluster-cidr"} {
		if !strings.Contains(policyUsage, flag) {
			t.Errorf("brig policy --help does not name %s", flag)
		}
	}
}

// A --name or --selector value Kubernetes would refuse is a usage error, as
// the other flag values are, and nothing is printed. Before, --selector was
// never checked, a bad --name failed inside Render as a plain error, and a
// repeated --selector key silently replaced the earlier value.
func TestRenderCiliumRefusesABadNameOrSelectorAsUsage(t *testing.T) {
	path := writeRenderFile(t, renderDenyBody)
	for name, args := range map[string][]string{
		"bad name":            {"render-cilium", path, "--name", "Web_Only"},
		"bad selector key":    {"render-cilium", path, "--name", "x", "--selector", "app name=web"},
		"bad selector value":  {"render-cilium", path, "--name", "x", "--selector", "app=-web"},
		"bad selector prefix": {"render-cilium", path, "--name", "x", "--selector", "Example.COM/app=web"},
		"long selector value": {"render-cilium", path, "--name", "x", "--selector", "app=" + strings.Repeat("a", 64)},
		"repeated selector":   {"render-cilium", path, "--name", "x", "--selector", "app=web", "--selector", "app=api"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return policyCmd(args) })
			var ue *usageError
			if !errors.As(err, &ue) {
				t.Errorf("err = %v, want a usage error", err)
			}
			if out != "" {
				t.Errorf("printed before failing: %q", out)
			}
		})
	}
	// Labels Kubernetes takes still render: a prefixed key, an empty value,
	// and Cilium's k8s: source prefix.
	out, err := captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--name", "x",
			"--selector", "app.kubernetes.io/name=web", "--selector", "tier=", "--selector", "k8s:team=a_b.c"})
	})
	if err != nil {
		t.Fatalf("valid labels refused: %v", err)
	}
	for _, want := range []string{"app.kubernetes.io/name: web", "k8s:team: a_b.c"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// A run and `brig policy check` refuse a passthrough route that the egress
// reaches, and render-cilium did not check: a policy with default allow and
// a passthrough route rendered as allow-all, so the pod sent its own key
// straight to api.anthropic.com. It is refused now, and nothing is printed.
// The same route under a deny default still renders.
func TestRenderCiliumRefusesAPassthroughRouteThatEgressReaches(t *testing.T) {
	const route = "  routes:\n    - name: anthropic\n      preset: anthropic-api-key\n      passthrough: true\n"
	head := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: pass\nspec:\n"
	open := writeRenderFile(t, head+"  egress:\n    default: allow\n"+route)
	out, err := captureStdout(t, func() error { return policyCmd([]string{"render-cilium", open}) })
	if err == nil {
		t.Fatalf("a passthrough route under an allow default rendered:\n%s", out)
	}
	if out != "" {
		t.Errorf("printed before failing: %q", out)
	}
	if !strings.Contains(err.Error(), "route anthropic of policy pass is passthrough") {
		t.Errorf("refusal does not name the route: %v", err)
	}
	closed := writeRenderFile(t, head+"  egress:\n    default: deny\n"+route)
	if _, err := captureStdout(t, func() error { return policyCmd([]string{"render-cilium", closed}) }); err != nil {
		t.Errorf("a passthrough route under a deny default was refused: %v", err)
	}
}

// Cilium reads app, k8s:app and any:app as one label, so --selector keys
// that differ only by that source prefix are the same key given twice.
// Before, they passed as distinct keys, and with different values the
// endpointSelector matched no pod.
func TestRenderCiliumRefusesASelectorKeyGivenTwiceUnderAPrefix(t *testing.T) {
	path := writeRenderFile(t, renderDenyBody)
	_, err := captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--name", "x", "--selector", "app=claude", "--selector", "k8s:app=agent"})
	})
	var ue *usageError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "twice") {
		t.Errorf("err = %v, want a usage error naming the key given twice", err)
	}
}

// --cluster opens every pod and node to the pod, so a passthrough route to
// an upstream inside the cluster would let the guest reach it past the
// broker with its own key. It is refused under --cluster, as a deny host
// is, whether the upstream is written in full, as an address, or as a short
// name the pod's resolver completes to a Service: a single label, or a name
// ending in .svc or .svc.cluster. Before, the short names rendered. The same
// route renders without --cluster, and a passthrough route to an upstream
// outside the cluster renders under it.
func TestRenderCiliumRefusesAnInClusterPassthroughUnderCluster(t *testing.T) {
	head := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: gw\nspec:\n  egress:\n    default: deny\n"
	route := func(upstream string) string {
		return writeRenderFile(t, head+"  routes:\n    - name: gateway\n      upstream: "+upstream+
			"\n      passthrough: true\n      guest:\n        env:\n          GW_URL: \"{route.url}\"\n")
	}
	for _, upstream := range []string{
		"https://llm-gateway.ai.svc.cluster.local",
		"https://llm-gateway.ai.svc.cluster",
		"https://llm-gateway.ai.svc",
		"https://llm-gateway",
		"https://10.2.3.4",
	} {
		path := route(upstream)
		_, err := captureStdout(t, func() error { return policyCmd([]string{"render-cilium", path, "--cluster"}) })
		if err == nil || !strings.Contains(err.Error(), "route gateway of policy gw is passthrough") || !strings.Contains(err.Error(), "--cluster") {
			t.Errorf("%s under --cluster: err = %v, want the refusal naming the route and --cluster", upstream, err)
		}
		if _, err := captureStdout(t, func() error { return policyCmd([]string{"render-cilium", path}) }); err != nil {
			t.Errorf("%s without --cluster was refused: %v", upstream, err)
		}
	}
	external := route("https://llm.example.com")
	if _, err := captureStdout(t, func() error { return policyCmd([]string{"render-cilium", external, "--cluster"}) }); err != nil {
		t.Errorf("a passthrough to an external upstream was refused under --cluster: %v", err)
	}
	outside := writeRenderFile(t, head+"  routes:\n    - name: anthropic\n      preset: anthropic-api-key\n      passthrough: true\n")
	if _, err := captureStdout(t, func() error { return policyCmd([]string{"render-cilium", outside, "--cluster"}) }); err != nil {
		t.Errorf("a passthrough to an upstream outside the cluster was refused under --cluster: %v", err)
	}
}

// A deny host the object leaves out is named on stderr, and stdout holds only
// the object, so it can be piped to kubectl.
func TestRenderCiliumWarnsOfADroppedDenyHost(t *testing.T) {
	path := writeRenderFile(t, `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: dropped
spec:
  egress:
    default: deny
    allow:
      - host: api.example.com
    deny:
      - host: evil.example.com
`)
	var out string
	var err error
	stderr := captureStderr(t, func() {
		out, err = captureStdout(t, func() error { return policyCmd([]string{"render-cilium", path}) })
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, `"evil.example.com" is left out`) {
		t.Errorf("stderr does not name the dropped host: %q", stderr)
	}
	if strings.Contains(out, "evil.example.com") || !strings.HasPrefix(out, "apiVersion:") {
		t.Errorf("stdout is not the object alone:\n%s", out)
	}
}

// --cluster-cidr reaches the renderer: a deny of the cluster's range renders
// the cluster deny, and without the flag the same policy is refused with a
// pointer to it.
func TestRenderCiliumHonorsClusterCIDR(t *testing.T) {
	path := writeRenderFile(t, `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: lan
spec:
  egress:
    default: allow
    deny:
      - cidr: 10.0.0.0/8
`)
	out, err := captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--cluster-cidr", "10.2.0.0/16"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"remote-node", "kube-apiserver", "operator: NotIn", "endPort: 65535"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	_, err = captureStdout(t, func() error { return policyCmd([]string{"render-cilium", path}) })
	if err == nil || !strings.Contains(err.Error(), "--cluster-cidr") {
		t.Errorf("err = %v, want a refusal naming --cluster-cidr", err)
	}
	_, err = captureStdout(t, func() error {
		return policyCmd([]string{"render-cilium", path, "--cluster-cidr", "10.2.0.0"})
	})
	var ue *usageError
	if !errors.As(err, &ue) {
		t.Errorf("a bad --cluster-cidr: err = %v, want a usage error", err)
	}
}

// An allow of part of the cluster stays closed, and stderr says so.
func TestRenderCiliumWarnsOfAClosedClusterAllow(t *testing.T) {
	path := writeRenderFile(t, `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: one-pod
spec:
  egress:
    default: deny
    allow:
      - cidr: 10.2.145.91/32
`)
	var err error
	stderr := captureStderr(t, func() {
		_, err = captureStdout(t, func() error {
			return policyCmd([]string{"render-cilium", path, "--cluster-cidr", "10.2.0.0/16"})
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, `allow[0] cidr "10.2.145.91/32" covers part of the cluster`) {
		t.Errorf("stderr = %q", stderr)
	}
}

// check refuses a plugin the run would refuse before boot, in the run's words.
func TestCheckRefusesAPluginTheRunRefuses(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	stubDetectRuntimeFor(t, func(runtime.Preference) (runtime.Runtime, error) {
		return routingRuntime{doctorRuntime{bin: "hull"}, nil}, nil
	})
	loadTestProfiles(t)
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "closed", "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: closed\n"+
		"spec:\n  egress:\n    default: deny\n")
	body := "name: plugged\nbinary: x\nimage: example.com/x:1\nguestHome: /root\nmem: 1024\ncpus: 1\npolicy: [closed]\n" +
		"pluginInstall: \"true\"\nplugins: [{name: nofire, repo: NOFireAI/skills}]\n"
	if err := os.WriteFile(filepath.Join(profile.Dir(), "plugged.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profile.Load(profile.Dir()); err != nil {
		t.Fatal(err)
	}
	var err error
	captureStderr(t, func() { _, err = captureStdout(t, func() error { return checkPolicy([]string{"plugged"}) }) })
	want := `brig refuses the run of plugged before boot: plugin "nofire" needs github.com. Allow it in policy "closed"`
	if err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
}
