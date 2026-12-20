package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// --user and --workdir take a value, in both spellings, and split has to know it:
// without the value bit, `brig sh --user nobody claude ls` reads nobody as the
// ref and claude as the command.
func TestParseUserAndCwd(t *testing.T) {
	for _, args := range [][]string{
		{"--user", "nobody", "--workdir", "/tmp/run", "claude", "id", "-u"},
		{"--user=nobody", "--workdir=/tmp/run", "claude", "id", "-u"},
	} {
		o, profileName, tail, err := parse("sh", args)
		if err != nil {
			t.Fatalf("brig sh %v: %v", args, err)
		}
		if profileName != "claude" || o.user != "nobody" || o.cwd != "/tmp/run" {
			t.Errorf("brig sh %v: profile %q user %q cwd %q", args, profileName, o.user, o.cwd)
		}
		if want := []string{"id", "-u"}; !slices.Equal(tail, want) {
			t.Errorf("brig sh %v: tail %q, want %q", args, tail, want)
		}
	}
	// Once the command has started, its words are its own, flag or not.
	o, _, tail, err := parse("sh", []string{"claude", "ls", "--user", "x"})
	if err != nil {
		t.Fatal(err)
	}
	if o.userGiven || !slices.Equal(tail, []string{"ls", "--user", "x"}) {
		t.Errorf("a --user after the ref was read as brig's: user %q, tail %q", o.user, tail)
	}
}

// A value no guest could mean is a usage error before anything boots. An
// empty one most of all: `--user "$U"` with U unset must not run the command
// as the image's user, which is usually root, as if nothing had been asked.
func TestParseRefusesBadUserAndCwd(t *testing.T) {
	for _, args := range [][]string{
		{"--user", "", "claude", "ls"},
		{"--user=", "claude", "ls"},
		{"--user", "-x", "claude", "ls"},
		{"--user", "a b", "claude", "ls"},
		{"--user", "1000:", "claude", "ls"},
		{"--user", ":1000", "claude", "ls"},
		{"--user", "a:b:c", "claude", "ls"},
		{"--workdir", "", "claude", "ls"},
		{"--workdir=", "claude", "ls"},
		{"--workdir", "work", "claude", "ls"},
		{"--workdir", "./work", "claude", "ls"},
	} {
		_, _, _, err := parse("sh", args)
		var usage *usageError
		if !errors.As(err, &usage) {
			t.Errorf("brig sh %q: err = %v, want a usage error", args, err)
		}
	}
	for _, user := range []string{"nobody", "65534", "65534:65534", "www-data", "svc_1:staff"} {
		if _, _, _, err := parse("sh", []string{"--user", user, "claude", "ls"}); err != nil {
			t.Errorf("--user %s: %v", user, err)
		}
	}
}

// Only the verbs that run a command of the reader's take the flags. On any
// other they would be accepted and do nothing, and on run they would start an
// agent as a user, or in a directory, that no plan describes.
func TestUserAndCwdBelongToSh(t *testing.T) {
	for _, verb := range []string{"run", "stop", "rm", "info", "plan"} {
		for _, flag := range [][]string{{"--user", "nobody"}, {"--workdir", "/tmp"}} {
			rt := &removeRuntime{}
			removeHost(t, rt)
			args := append(append([]string{verb}, flag...), "faker")
			var err error
			captureStderr(t, func() { _, err = run2(t, args) })
			var usage *usageError
			if !errors.As(err, &usage) || !strings.Contains(err.Error(), flag[0]) ||
				!strings.Contains(err.Error(), "brig sh") {
				t.Errorf("brig %s: %v, want a usage error that names %s and brig sh",
					strings.Join(args, " "), err, flag[0])
			}
			if len(rt.removed) != 0 {
				t.Errorf("brig %s removed %v", strings.Join(args, " "), rt.removed)
			}
		}
	}
	for _, verb := range []string{"sh", "exec"} {
		opts, _, _, err := parse(verb, []string{"--user", "nobody", "--workdir", "/tmp", "faker", "true"})
		if err != nil {
			t.Fatal(err)
		}
		if err := refuseExecFlags(verb, opts); err != nil {
			t.Errorf("brig %s refused --user and --workdir: %v", verb, err)
		}
	}
}

// `brig sh --target` takes the flags as `brig sh <ref>` does, and they reach
// the exec in the session's sandbox.
func TestShATargetTakesUserAndCwd(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	seedTargetSession(t, rt, root, "dev", "")
	t.Chdir(root)
	if _, _, err := runQuiet(t, "sh", "--user", "65534:65534", "--workdir", "/tmp/run", "--target", "dev", "--", "id"); err != nil {
		t.Fatalf("sh --user --workdir --target dev: %v", err)
	}
	if len(rt.execs) != 1 {
		t.Fatalf("execs %+v, want one", rt.execs)
	}
	if got := rt.execs[0]; got.User != "65534:65534" || got.Cwd != "/tmp/run" {
		t.Errorf("ran as %q in %q, want 65534:65534 in /tmp/run", got.User, got.Cwd)
	}
}

// --user and --workdir are sh's. A line that puts one after the ref on another
// verb must not be told to move it before the profile, where it is refused,
// and completion must not offer it there.
func TestUserAndWorkdirAreOfferedOnlyWhereTheyAreRead(t *testing.T) {
	for _, long := range []string{"user", "workdir"} {
		for _, verb := range []string{"sh", "exec"} {
			if !honorsRunLine(verb, long) {
				t.Errorf("brig %s does not read --%s on its run line", verb, long)
			}
		}
		for _, verb := range []string{"run", "stop", "rm", "info", "plan"} {
			if honorsRunLine(verb, long) {
				t.Errorf("brig %s reads --%s on its run line, and refuseExecFlags refuses it", verb, long)
			}
			if slices.Contains(flagSpellings(posRun, verb), "--"+long) {
				t.Errorf("completion offers --%s on brig %s", long, verb)
			}
		}
	}
	if where, readable := tailAdvice("run", "--workdir"); readable {
		t.Errorf("brig run is told to put --workdir %s, where it is refused", where)
	}
}

// --tty and --no-tty decide the terminal of a command. A verb that runs none
// refuses them, as it refuses --user, and removes nothing.
func TestTTYFlagsAreRefusedWhereNoCommandRuns(t *testing.T) {
	for _, verb := range []string{"stop", "rm", "info", "plan"} {
		for _, flag := range []string{"--tty", "--no-tty"} {
			rt := &removeRuntime{}
			removeHost(t, rt)
			args := []string{verb, flag, "faker"}
			var err error
			captureStderr(t, func() { _, err = run2(t, args) })
			var usage *usageError
			if !errors.As(err, &usage) || !strings.Contains(err.Error(), flag) {
				t.Errorf("brig %s: %v, want a usage error that names %s", strings.Join(args, " "), err, flag)
			}
			if len(rt.removed) != 0 {
				t.Errorf("brig %s removed %v", strings.Join(args, " "), rt.removed)
			}
			if slices.Contains(flagSpellings(posRun, verb), flag) {
				t.Errorf("completion offers %s on brig %s", flag, verb)
			}
		}
	}
	for _, verb := range []string{"run", "sh", "exec"} {
		opts, _, _, err := parse(verb, []string{"--no-tty", "faker", "true"})
		if err != nil {
			t.Fatal(err)
		}
		if err := refuseExecFlags(verb, opts); err != nil {
			t.Errorf("brig %s refused --no-tty: %v", verb, err)
		}
	}
}

// run -d and a graphical profile run no command of the reader's, so the
// terminal flags are refused there too, before anything boots.
func TestTTYFlagsAreRefusedOnADetachedAndAGraphicalRun(t *testing.T) {
	for _, args := range [][]string{
		{"run", "-d", "--no-tty", "faker"},
		{"run", "-d", "--tty", "faker"},
		{"run", "--no-tty", "claude-desktop"},
	} {
		rt := &removeRuntime{}
		removeHost(t, rt)
		var err error
		captureStderr(t, func() { _, err = run2(t, args) })
		var usage *usageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), "-tty") {
			t.Errorf("brig %s: %v, want a usage error that names the flag", strings.Join(args, " "), err)
		}
	}
}

// sh reads -d and ignores it, so its command runs and --no-tty still decides
// its terminal: only run -d runs nothing.
func TestTTYFlagsWithDetachAreRefusedOnRunAlone(t *testing.T) {
	opts, _, _, err := parse("sh", []string{"-d", "--no-tty", "faker", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseExecFlags("sh", opts); err != nil {
		t.Errorf("brig sh -d --no-tty was refused: %v", err)
	}
	if err := refuseExecFlags("run", opts); err == nil {
		t.Error("brig run -d --no-tty was accepted")
	}
}
