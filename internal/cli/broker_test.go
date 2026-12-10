package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/wrap"
)

func TestBrokerOperand(t *testing.T) {
	cases := []struct {
		name    string
		sub     string
		args    []string
		revoke  bool
		want    brokerArgs
		wantErr string
	}{
		{name: "a sandbox", sub: "revoke", args: []string{"brig-a"}, revoke: true, want: brokerArgs{id: "brig-a"}},
		{name: "a reason after it", sub: "revoke", args: []string{"brig-a", "--reason", "egress"}, revoke: true,
			want: brokerArgs{id: "brig-a", reason: "egress"}},
		{name: "a reason before it", sub: "revoke", args: []string{"--reason", "egress", "brig-a"}, revoke: true,
			want: brokerArgs{id: "brig-a", reason: "egress"}},
		{name: "an inline reason", sub: "revoke", args: []string{"brig-a", "--reason=egress"}, revoke: true,
			want: brokerArgs{id: "brig-a", reason: "egress"}},
		{name: "an empty inline reason", sub: "revoke", args: []string{"brig-a", "--reason="}, revoke: true,
			want: brokerArgs{id: "brig-a"}},
		{name: "force", sub: "revoke", args: []string{"--force", "brig-a"}, revoke: true,
			want: brokerArgs{id: "brig-a", force: true}},
		{name: "a reinstate takes a sandbox", sub: "reinstate", args: []string{"brig-a"}, want: brokerArgs{id: "brig-a"}},
		{name: "a reason with no value", sub: "revoke", args: []string{"brig-a", "--reason"}, revoke: true,
			wantErr: "--reason takes a value"},
		{name: "no sandbox", sub: "revoke", args: []string{"--reason", "x"}, revoke: true,
			wantErr: "takes a sandbox"},
		{name: "two sandboxes", sub: "revoke", args: []string{"brig-a", "brig-b"}, revoke: true,
			wantErr: "takes one sandbox"},
		{name: "an unknown flag", sub: "revoke", args: []string{"brig-a", "--now"}, revoke: true,
			wantErr: "does not take --now"},
		{name: "a ref with an at sign", sub: "revoke", args: []string{"claude-code@refactor"}, revoke: true,
			wantErr: "not the ref"},
		{name: "a ref with a slash", sub: "revoke", args: []string{"@p/dev"}, revoke: true,
			wantErr: "not the ref"},
		{name: "a name with a space", sub: "revoke", args: []string{"brig a"}, revoke: true,
			wantErr: "not the ref"},
		{name: "a reinstate takes no reason", sub: "reinstate", args: []string{"brig-a", "--reason", "x"},
			wantErr: "does not take --reason"},
		{name: "a reinstate takes no force", sub: "reinstate", args: []string{"brig-a", "--force"},
			wantErr: "does not take --force"},
		{name: "a reinstate with no sandbox", sub: "reinstate", wantErr: "takes a sandbox"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := brokerOperand(tc.sub, tc.args, tc.revoke)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("brokerOperand(%q) = %+v, %v, want an error naming %q", tc.args, got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("brokerOperand(%q) = %+v, %v, want %+v", tc.args, got, err, tc.want)
			}
		})
	}
}

// stubBroker replaces the broker call and the list of sandboxes. The returned
// slice holds each id the broker was asked to revoke.
func stubBroker(t *testing.T, known []string, answer injector.RevokeResponse) *[]string {
	t.Helper()
	var asked []string
	prevRevoke, prevKnown := brokerRevoke, knownSandboxes
	brokerRevoke = func(id string, r injector.RevokeRequest) (injector.RevokeResponse, error) {
		asked = append(asked, id+"|"+r.Reason)
		answer.Revocation = injector.Revocation{ID: id, At: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
		return answer, nil
	}
	knownSandboxes = func() []string { return known }
	prevRef, prevProject := refOfSandbox, lookupProject
	// brig-claude-code is a profile run with the ref claude-code. brig-dev-0123
	// is session fix of target dev, which has no ref. Any other name has neither.
	refOfSandbox = func(name string) string {
		if name == "brig-claude-code" {
			return "claude-code"
		}
		return ""
	}
	lookupProject = func(name string) (wrap.ProjectSession, bool) {
		if name == "brig-dev-0123" {
			return wrap.ProjectSession{Sandbox: name, Root: "/work/app", Target: "dev", Session: "fix"}, true
		}
		return wrap.ProjectSession{}, false
	}
	t.Cleanup(func() {
		brokerRevoke, knownSandboxes, refOfSandbox, lookupProject = prevRevoke, prevKnown, prevRef, prevProject
	})
	return &asked
}

// A name that is not a sandbox is not recorded: the operator who typed the
// profile name for the sandbox name would otherwise be told it worked while
// the sandbox kept registering.
func TestBrokerRevokeRefusesANameThatMatchesNoSandbox(t *testing.T) {
	asked := stubBroker(t, []string{"brig-claude-code"}, injector.RevokeResponse{})
	var out bytes.Buffer
	err := brokerCmd(&out, []string{"revoke", "claude-code", "--reason", "unexpected egress"})
	if err == nil {
		t.Fatal("revoking a name that matches no sandbox succeeded")
	}
	var usage *usageError
	if errors.As(err, &usage) {
		t.Errorf("a name that matches nothing is a usage error: %v", err)
	}
	for _, want := range []string{"no sandbox named claude-code", "nothing was revoked", "--force"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if len(*asked) != 0 {
		t.Errorf("the broker was asked to revoke %q", *asked)
	}
	if out.Len() != 0 {
		t.Errorf("a refused revoke printed %q", out.String())
	}
}

func TestBrokerRevokeReportsWhatItDid(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		known  []string
		answer injector.RevokeResponse
		want   []string
		asked  string
	}{
		{name: "a registered sandbox", args: []string{"revoke", "brig-claude-code", "--reason", "egress"},
			known: []string{"brig-claude-code"}, answer: injector.RevokeResponse{Removed: true},
			want:  []string{"brig-claude-code: broker access revoked at 2026-01-02T03:04:05Z", "tokens are refused now", "keeps running until you run `brig stop claude-code`\n"},
			asked: "brig-claude-code|egress"},
		{name: "a sandbox already revoked", args: []string{"revoke", "brig-claude-code", "--reason", "second"},
			known: []string{"brig-claude-code"}, answer: injector.RevokeResponse{Already: true},
			want: []string{"brig-claude-code: broker access was already revoked at 2026-01-02T03:04:05Z",
				"this revoke changed nothing and its reason was not recorded"},
			asked: "brig-claude-code|second"},
		{name: "a target sandbox", args: []string{"revoke", "brig-dev-0123"},
			known: []string{"brig-dev-0123"}, answer: injector.RevokeResponse{Removed: true},
			want:  []string{"keeps running until you run `brig stop --target dev --session fix -f /work/app/Brigfile`\n"},
			asked: "brig-dev-0123|"},
		{name: "a target sandbox the project index lost", args: []string{"revoke", "brig--lost-0123"},
			known: []string{"brig--lost-0123"}, answer: injector.RevokeResponse{Removed: true},
			want: []string{"keeps running until you stop it with `brig stop --target <target> [--session <session>]`, " +
				"naming the TARGET and SESSION that brig ls shows for it in its second table\n"},
			asked: "brig--lost-0123|"},
		{name: "a known sandbox with no route registered", args: []string{"revoke", "brig-claude-code"},
			known: []string{"brig-claude-code"}, answer: injector.RevokeResponse{},
			want:  []string{"revoked at 2026-01-02T03:04:05Z", "no route registered", "keeps running until you run `brig stop claude-code`\n"},
			asked: "brig-claude-code|"},
		{name: "a forced name nothing holds", args: []string{"revoke", "--force", "brig-gone"},
			answer: injector.RevokeResponse{},
			want: []string{"brig-gone: broker access revoked", "no route registered",
				"keeps running until you stop it with `brig stop <ref>`, the REF that brig ls shows for it " +
					"in its first table. A sandbox that is already removed has nothing to stop\n"},
			asked: "brig-gone|"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			asked := stubBroker(t, tc.known, tc.answer)
			var out bytes.Buffer
			if err := brokerCmd(&out, tc.args); err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output %q does not contain %q", out.String(), want)
				}
			}
			if len(*asked) != 1 || (*asked)[0] != tc.asked {
				t.Errorf("the broker was asked %q, want %q", *asked, tc.asked)
			}
		})
	}
}

// brig broker revoked says what ends each revocation: a fresh boot for one
// scoped to a boot, as a host agent records it, and only a reinstatement for
// one brig broker revoke records. Without it the two read the same, and a
// person cannot tell which one a fresh boot will lift.
func TestBrokerRevokedSaysWhatEndsEachRevocation(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	prev := brokerRevocations
	brokerRevocations = func() ([]injector.Revocation, error) {
		return []injector.Revocation{
			{ID: "brig-a", At: at, By: "deployment", Reason: "contained", Scope: injector.ScopeBoot},
			{ID: "brig-b", At: at, Reason: "unexpected egress"},
		}, nil
	}
	t.Cleanup(func() { brokerRevocations = prev })
	var out bytes.Buffer
	if err := brokerCmd(&out, []string{"revoked"}); err != nil {
		t.Fatal(err)
	}
	want := "brig-a  2026-01-02T03:04:05Z  until a fresh boot  by deployment  contained\n" +
		"brig-b  2026-01-02T03:04:05Z  until reinstated  unexpected egress\n"
	if out.String() != want {
		t.Errorf("brig broker revoked printed\n%s\nwant\n%s", out.String(), want)
	}
}
