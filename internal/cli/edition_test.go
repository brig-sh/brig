package cli

import (
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
)

// Brig Community has no brig login. The verb is answered with a hint rather
// than as an unknown word, and it touches nothing: no keychain, no network.
// The keychain is left alone by construction, since cmd/brig does not link
// the login store (TestRunPathCannotOpenTheLoginStore).
func TestCommunityLoginAndLogoutAreAHint(t *testing.T) {
	for verb, does := range map[string]string{"login": "log in to NOFire AI", "logout": "log out of NOFire AI"} {
		for _, args := range [][]string{{verb}, {verb, "https://my.nofire.ai", "--device"}, {verb, "--help"}} {
			want := "brig " + verb + " is part of Brig Enterprise, and this is Brig Community. Install Brig Enterprise to " + does
			out, err := captureStdout(t, func() error { return run(args) })
			if err == nil || err.Error() != want {
				t.Errorf("brig %s: err = %v, want %q", strings.Join(args, " "), err, want)
			}
			if exitCode(err) != exitFailure {
				t.Errorf("brig %s exits %d, want %d", strings.Join(args, " "), exitCode(err), exitFailure)
			}
			if out != "" {
				t.Errorf("brig %s printed %q, want nothing on stdout", strings.Join(args, " "), out)
			}
		}
	}
}

// Brig Community has no brig host either: the verb is a hint, it is not in the
// help text, and completion does not offer it.
func TestCommunityHostIsAHintAndNotListed(t *testing.T) {
	for _, args := range [][]string{{"host"}, {"host", "status"}, {"host", "env"}} {
		out, err := captureStdout(t, func() error { return run(args) })
		want := "brig host is part of Brig Enterprise, and this is Brig Community. Install Brig Enterprise to show the host record of a NOFire AI deployment"
		if err == nil || err.Error() != want || out != "" {
			t.Errorf("brig %s: err = %v, out = %q", strings.Join(args, " "), err, out)
		}
	}
	out, err := captureStdout(t, func() error { return run([]string{"help"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "brig host") {
		t.Errorf("brig help lists brig host:\n%s", out)
	}
	if _, got := complete([]string{"ho"}); slices.Contains(got, "host") {
		t.Errorf("completion offers %v", got)
	}
}

// Help and completion offer only commands that work, so Brig Community does
// not list brig login or brig logout.
func TestCommunityHelpAndCompletionDoNotOfferLogin(t *testing.T) {
	out, err := captureStdout(t, func() error { return run([]string{"help"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "brig login") || strings.Contains(out, "brig logout") {
		t.Errorf("brig help lists login or logout:\n%s", out)
	}
	if _, got := complete([]string{"log"}); slices.Contains(got, "login") || slices.Contains(got, "logout") {
		t.Errorf("completion offers %v", got)
	}
}

// registerForTest records o as Main would, and undoes it when the test ends.
func registerForTest(t *testing.T, o Options) {
	t.Helper()
	oldVerbs, oldUsages, oldText, oldEdition, oldAttach, oldSource := slices.Clone(verbs), maps.Clone(verbUsages), usageText, edition, attachHook, policySourceHook
	oldCredential, oldBooted := mcpCredentialHook, bootedHook
	t.Cleanup(func() {
		verbs, verbUsages, usageText, edition, attachHook, policySourceHook = oldVerbs, oldUsages, oldText, oldEdition, oldAttach, oldSource
		mcpCredentialHook, bootedHook = oldCredential, oldBooted
		commands = map[string]Command{}
	})
	register(o)
}

// A command a build adds is run, helped and completed like the verbs every
// build has, and brig version names the build.
func TestARegisteredCommandIsRunHelpedAndCompleted(t *testing.T) {
	var got []string
	registerForTest(t, Options{Edition: "enterprise", Commands: []Command{{
		Verb:     "login",
		Synopsis: "  brig login [URL]                               log in\n",
		Usage:    "brig login -- log in\n",
		Complete: func(rest []string, cur string) []string { return []string{"--device", "--ttl"} },
		Run: func(out io.Writer, args []string) error {
			got = args
			_, err := io.WriteString(out, "ran\n")
			return err
		},
	}}})

	out, err := captureStdout(t, func() error { return run([]string{"login", "https://x.example", "--device"}) })
	if err != nil || out != "ran\n" || !slices.Equal(got, []string{"https://x.example", "--device"}) {
		t.Errorf("brig login: out %q, err %v, args %q", out, err, got)
	}
	out, _ = captureStdout(t, func() error { return run([]string{"help"}) })
	if !strings.Contains(out, "  brig login [URL]                               log in\n"+usageAnchor) {
		t.Errorf("brig help does not list login above telemetry:\n%s", out)
	}
	for _, args := range [][]string{{"login", "--help"}, {"help", "login"}} {
		out, _ = captureStdout(t, func() error { return run(args) })
		if out != "brig login -- log in\n" {
			t.Errorf("brig %s printed %q, want the command's usage", strings.Join(args, " "), out)
		}
	}
	if _, got := complete([]string{"log"}); !slices.Contains(got, "login") {
		t.Errorf("completion offers %v, want login", got)
	}
	if dir, got := complete([]string{"login", "--t"}); dir != dirNames || !slices.Equal(got, []string{"--ttl"}) {
		t.Errorf("login --t completes to %s %v, want --ttl", dir, got)
	}
	out, _ = captureStdout(t, func() error { return run([]string{"version"}) })
	if !strings.HasSuffix(out, ", enterprise)\n") {
		t.Errorf("brig version printed %q, want the enterprise edition", out)
	}
}

// A hidden command is for a program, not a person: dispatch runs it, but help
// and completion do not name it, and brig help <verb> has no usage for it.
func TestAHiddenCommandIsRunButNotListed(t *testing.T) {
	var got []string
	registerForTest(t, Options{Commands: []Command{{
		Verb:   "hidden-helper",
		Usage:  "brig hidden-helper -- for a program\n",
		Hidden: true,
		Run: func(out io.Writer, args []string) error {
			got = args
			_, err := io.WriteString(out, "ran\n")
			return err
		},
	}}})

	out, err := captureStdout(t, func() error { return run([]string{"hidden-helper", "x"}) })
	if err != nil || out != "ran\n" || !slices.Equal(got, []string{"x"}) {
		t.Errorf("brig hidden-helper: out %q, err %v, args %q", out, err, got)
	}
	for _, args := range [][]string{{"help"}, {"help", "hidden-helper"}} {
		out, _ = captureStdout(t, func() error { return run(args) })
		if strings.Contains(out, "hidden-helper") {
			t.Errorf("brig %s names the hidden command:\n%s", strings.Join(args, " "), out)
		}
	}
	if _, got := complete([]string{"hid"}); slices.Contains(got, "hidden-helper") {
		t.Errorf("completion offers %v", got)
	}
}

// A hidden command that stands in for a verb every build has may replace that
// verb's help: brig <verb> --help, -h and brig help <verb> answer before the
// command runs, so without it they print the core's text and never say what
// the build added.
func TestAHiddenCommandStandingInForACoreVerbReplacesItsHelp(t *testing.T) {
	const text = "brig policy -- and what this build adds\n"
	registerForTest(t, Options{Commands: []Command{{
		Verb:   "policy",
		Usage:  text,
		Hidden: true,
		Run:    func(io.Writer, []string) error { return nil },
	}}})
	for _, args := range [][]string{{"policy", "--help"}, {"policy", "-h"}, {"help", "policy"}} {
		out, err := captureStdout(t, func() error { return run(args) })
		if err != nil || out != text {
			t.Errorf("brig %s: %q, %v, want the build's text", strings.Join(args, " "), out, err)
		}
	}
}

// A build that stands in for brig policy gets the core's completion of it to
// offer, names only.
func TestCompletePolicyIsTheCoresCompletion(t *testing.T) {
	got := CompletePolicy(nil, "")
	for _, want := range []string{"attach", "check", "create", "edit", "ls", "render-cilium", "rm", "show"} {
		if !slices.Contains(got, want) {
			t.Errorf("CompletePolicy(nil, \"\") = %v, want %s", got, want)
		}
	}
	if got := CompletePolicy([]string{"show"}, "--"); !slices.Contains(got, "--json") {
		t.Errorf("CompletePolicy(show, --) = %v, want --json", got)
	}
	if got := CompletePolicy([]string{"render-cilium"}, ""); got != nil {
		t.Errorf("CompletePolicy(render-cilium, \"\") = %v, want nothing where the core completes a path", got)
	}
}

// The added verbs' lines go above a line of usage, so that line must stay.
func TestUsageHasTheAnchorForAddedVerbs(t *testing.T) {
	if !strings.Contains(usage, "\n"+usageAnchor) {
		t.Errorf("usage has no line %q for added verbs to go above", usageAnchor)
	}
}
