package cli

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/injector"
)

// fakeGrantValue is the credential the grant tests pipe in. Finding it in
// what the command prints, or in an error, is a leak.
const fakeGrantValue = "fake-granted-value-for-the-cli-tests"

// sentGrant is one grant the command handed the broker.
type sentGrant struct {
	args    grantArgs
	request injector.GrantRequest
}

// stubGrants replaces the broker calls of grant and ungrant. The returned
// slices hold each grant the command sent, and each revoke as
// "<sandbox>|<grant id>". err, when set, is what the broker answers.
func stubGrants(t *testing.T, err error) (*[]sentGrant, *[]string) {
	t.Helper()
	var sent []sentGrant
	var revoked []string
	prevGrant, prevUngrant := brokerGrant, brokerUngrant
	brokerGrant = func(a grantArgs, g injector.GrantRequest) (injector.GrantResponse, error) {
		sent = append(sent, sentGrant{a, g})
		if err != nil {
			return injector.GrantResponse{}, err
		}
		return injector.GrantResponse{GrantID: g.GrantID, State: injector.GrantActive, ExpiresAt: g.ExpiresAt}, nil
	}
	brokerUngrant = func(id, grantID string) (injector.UngrantResponse, error) {
		revoked = append(revoked, id+"|"+grantID)
		if err != nil {
			return injector.UngrantResponse{}, err
		}
		return injector.UngrantResponse{State: injector.GrantRevoked}, nil
	}
	t.Cleanup(func() { brokerGrant, brokerUngrant = prevGrant, prevUngrant })
	return &sent, &revoked
}

// The credential of a grant is what standard input holds, without the line
// ending echo adds. The command prints the grant and never the credential.
func TestBrokerGrantSendsTheValueOnStandardInput(t *testing.T) {
	for name, tc := range map[string]struct {
		stdin string
		args  []string
		want  grantArgs
	}{
		"a route": {fakeGrantValue + "\n",
			[]string{"grant", "brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "1h"},
			grantArgs{id: "brig-a", route: "inventory", grantID: "g-1", expiresIn: time.Hour}},
		"an mcp server, flags first and inline": {fakeGrantValue + "\r\n",
			[]string{"grant", "--mcp=nofire", "--id=g-2", "--expires-in=90s", "brig-a"},
			grantArgs{id: "brig-a", mcp: "nofire", grantID: "g-2", expiresIn: 90 * time.Second}},
		"no line ending": {fakeGrantValue,
			[]string{"grant", "brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "24h"},
			grantArgs{id: "brig-a", route: "inventory", grantID: "g-1", expiresIn: 24 * time.Hour}},
	} {
		t.Run(name, func(t *testing.T) {
			sent, _ := stubGrants(t, nil)
			pipeStdin(t, tc.stdin)
			var out bytes.Buffer
			before := time.Now()
			if err := brokerCmd(&out, tc.args); err != nil {
				t.Fatal(err)
			}
			if len(*sent) != 1 {
				t.Fatalf("the broker was sent %d grants, want 1", len(*sent))
			}
			got := (*sent)[0]
			if got.args != tc.want {
				t.Errorf("the grant was for %+v, want %+v", got.args, tc.want)
			}
			if got.request.Value != fakeGrantValue || got.request.GrantID != tc.want.grantID {
				t.Errorf("the grant carried id %q and a value of %d bytes, want %q and the %d bytes on stdin",
					got.request.GrantID, len(got.request.Value), tc.want.grantID, len(fakeGrantValue))
			}
			if d := got.request.ExpiresAt.Sub(before); d < tc.want.expiresIn || d > tc.want.expiresIn+time.Minute {
				t.Errorf("the grant expires in %s, want %s", d, tc.want.expiresIn)
			}
			if strings.Contains(out.String(), fakeGrantValue) {
				t.Errorf("the command printed the credential: %q", out.String())
			}
			for _, want := range []string{"brig-a", tc.want.grantID, "active", "brig broker ungrant brig-a " + tc.want.grantID} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("the output does not say %q: %q", want, out.String())
				}
			}
		})
	}
}

// A credential given any way but standard input is refused, and nothing is
// sent: an argument is readable by every process of the host, and so is the
// environment. Each refusal says where the credential goes, and none
// repeats it. Standard input holds a good value throughout, so a refusal is
// for the command line and not for a missing value.
func TestBrokerGrantRefusesAValueGivenAnyWayButStandardInput(t *testing.T) {
	good := []string{"grant", "brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "1h"}
	for name, extra := range map[string][]string{
		"--value":            {"--value", fakeGrantValue},
		"--value inline":     {"--value=" + fakeGrantValue},
		"--token":            {"--token", fakeGrantValue},
		"--credential":       {"--credential=" + fakeGrantValue},
		"--secret":           {"--secret", fakeGrantValue},
		"-v":                 {"-v", fakeGrantValue},
		"a file":             {"-f", "/dev/null"},
		"--file":             {"--file=/dev/null"},
		"--from-env":         {"--from-env", "BRIG_GRANT_VALUE"},
		"--value-env":        {"--value-env=BRIG_GRANT_VALUE"},
		"--stdin=false":      {"--stdin=false"},
		"a second operand":   {fakeGrantValue},
		"a flag of its name": {"--" + fakeGrantValue},
	} {
		t.Run(name, func(t *testing.T) {
			sent, _ := stubGrants(t, nil)
			pipeStdin(t, "fake-value-on-stdin\n")
			t.Setenv("BRIG_GRANT_VALUE", fakeGrantValue)
			var out bytes.Buffer
			err := brokerCmd(&out, append(append([]string{}, good...), extra...))
			if err == nil {
				t.Fatalf("the command took %q", extra)
			}
			if !strings.Contains(err.Error(), "from standard input and from nowhere else") {
				t.Errorf("the refusal does not say where the credential goes: %v", err)
			}
			if strings.Contains(err.Error(), fakeGrantValue) {
				t.Errorf("the refusal repeats the credential: %v", err)
			}
			if strings.Contains(out.String(), fakeGrantValue) {
				t.Errorf("the command printed the credential: %q", out.String())
			}
			if len(*sent) != 0 {
				t.Errorf("the broker was sent %d grants for a refused command line", len(*sent))
			}
		})
	}
}

// No environment variable carries the credential: with the likely names all
// set and nothing on standard input the command has no value, and with a
// value on standard input that one is sent, whatever the environment holds.
func TestBrokerGrantReadsNoEnvironmentVariable(t *testing.T) {
	names := []string{"BRIG_GRANT_VALUE", "BRIG_BROKER_GRANT_VALUE", "BRIG_GRANT", "BRIG_BROKER_GRANT",
		"BRIG_GRANT_TOKEN", "BRIG_CREDENTIAL", "BRIG_VALUE", "GRANT_VALUE", "VALUE", "TOKEN"}
	good := []string{"grant", "brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "1h"}
	for _, n := range names {
		t.Setenv(n, fakeGrantValue)
	}
	t.Run("nothing on standard input", func(t *testing.T) {
		sent, _ := stubGrants(t, nil)
		pipeStdin(t, "")
		var out bytes.Buffer
		err := brokerCmd(&out, good)
		if err == nil || !strings.Contains(err.Error(), "no credential on standard input") {
			t.Fatalf("the command = %v, want a refusal for an empty standard input", err)
		}
		if len(*sent) != 0 {
			t.Errorf("the broker was sent %d grants with nothing on standard input", len(*sent))
		}
	})
	t.Run("another value on standard input", func(t *testing.T) {
		sent, _ := stubGrants(t, nil)
		pipeStdin(t, "fake-value-on-stdin\n")
		var out bytes.Buffer
		if err := brokerCmd(&out, good); err != nil {
			t.Fatal(err)
		}
		if len(*sent) != 1 || (*sent)[0].request.Value != "fake-value-on-stdin" {
			t.Errorf("the broker was sent %d grants, and not the value on standard input", len(*sent))
		}
	})
}

// A command line that does not say what the grant is for, what names it or
// when it ends is refused before standard input is read, and no refusal
// repeats what a flag was given.
func TestBrokerGrantOperand(t *testing.T) {
	for name, tc := range map[string]struct {
		args    []string
		wantErr string
	}{
		"no sandbox":          {[]string{"--route", "inventory", "--id", "g-1", "--expires-in", "1h"}, "takes a sandbox"},
		"a ref":               {[]string{"claude-code@fix", "--route", "inventory", "--id", "g-1", "--expires-in", "1h"}, "not the ref"},
		"no target":           {[]string{"brig-a", "--id", "g-1", "--expires-in", "1h"}, "--route NAME or --mcp SERVER"},
		"both targets":        {[]string{"brig-a", "--route", "a", "--mcp", "b", "--id", "g-1", "--expires-in", "1h"}, "not both"},
		"a route twice":       {[]string{"brig-a", "--route", "a", "--route", "b", "--id", "g-1", "--expires-in", "1h"}, "takes --route once"},
		"a route no value":    {[]string{"brig-a", "--id", "g-1", "--expires-in", "1h", "--route"}, "--route takes a value"},
		"a route not a name":  {[]string{"brig-a", "--route", fakeGrantValue + "/x", "--id", "g-1", "--expires-in", "1h"}, "--route takes the name"},
		"a server not a name": {[]string{"brig-a", "--mcp", "A B", "--id", "g-1", "--expires-in", "1h"}, "--mcp takes the name"},
		"no id":               {[]string{"brig-a", "--route", "inventory", "--expires-in", "1h"}, "takes --id"},
		"an id with a slash":  {[]string{"brig-a", "--route", "inventory", "--id", "a/b", "--expires-in", "1h"}, "the grant id is not"},
		"an id that is a secret": {[]string{"brig-a", "--route", "inventory", "--id", fakeGrantValue + "!", "--expires-in", "1h"},
			"the grant id is not"},
		"no expiry":          {[]string{"brig-a", "--route", "inventory", "--id", "g-1"}, "takes --expires-in"},
		"not a duration":     {[]string{"brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", fakeGrantValue}, "takes a duration"},
		"a bare number":      {[]string{"brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "3600"}, "takes a duration"},
		"zero":               {[]string{"brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "0s"}, "more than 0"},
		"negative":           {[]string{"brig-a", "--route", "inventory", "--id", "g-1", "--expires-in=-1h"}, "more than 0"},
		"more than a day":    {[]string{"brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "24h1s"}, "at most 24h0m0s"},
		"an unknown flag":    {[]string{"brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "1h", "--force"}, "and no other flag"},
		"a lone double dash": {[]string{"brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "1h", "--"}, "and no other flag"},
	} {
		t.Run(name, func(t *testing.T) {
			sent, _ := stubGrants(t, nil)
			pipeStdin(t, "fake-value-on-stdin\n")
			var out bytes.Buffer
			err := brokerCmd(&out, append([]string{"grant"}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("the command = %v, want an error naming %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), fakeGrantValue) {
				t.Errorf("the refusal repeats what a flag was given: %v", err)
			}
			if len(*sent) != 0 {
				t.Errorf("the broker was sent %d grants for a refused command line", len(*sent))
			}
		})
	}
}

// A value the broker could not hold is refused here, and the size of a
// grant is the bound, not the size of a secret of the store.
func TestBrokerGrantRefusesAValueItCannotSend(t *testing.T) {
	good := []string{"grant", "brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "1h"}
	for name, tc := range map[string]struct {
		stdin, wantErr string
		sends          bool
	}{
		"empty":            {"", "no credential on standard input", false},
		"a line ending":    {"\n", "no credential on standard input", false},
		"over the bound":   {strings.Repeat("a", injector.GrantMaxValue+1), "more than 16384 bytes", false},
		"far over":         {strings.Repeat("a", 1<<20), "more than 16384 bytes", false},
		"not UTF-8":        {"fake-\xffvalue", "not valid UTF-8", false},
		"at the bound":     {strings.Repeat("a", injector.GrantMaxValue) + "\r\n", "", true},
		"two line endings": {"fake-value\n\n", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			sent, _ := stubGrants(t, nil)
			pipeStdin(t, tc.stdin)
			var out bytes.Buffer
			err := brokerCmd(&out, good)
			if tc.sends {
				if err != nil || len(*sent) != 1 {
					t.Fatalf("the command = %v with %d grants sent, want one sent", err, len(*sent))
				}
				// One line ending is stripped and no more: the broker refuses
				// the value that still has one, and says so.
				if name == "two line endings" && (*sent)[0].request.Value != "fake-value\n" {
					t.Errorf("the value sent is %q, want one line ending stripped", (*sent)[0].request.Value)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("the command = %v, want an error naming %q", err, tc.wantErr)
			}
			if len(*sent) != 0 {
				t.Errorf("the broker was sent %d grants", len(*sent))
			}
			if name == "not UTF-8" && strings.Contains(err.Error(), "fake-") {
				t.Errorf("the refusal repeats the value: %v", err)
			}
		})
	}
}

// What the broker answers is passed on in its own words. A broker that is
// not running has no sandbox to grant to, and the command says so instead of
// starting one.
func TestBrokerGrantSaysWhatTheBrokerAnswered(t *testing.T) {
	good := []string{"grant", "brig-a", "--route", "inventory", "--id", "g-1", "--expires-in", "1h"}
	refusal := &injector.RefusedError{Status: http.StatusConflict,
		Message: "route inventory of sandbox brig-a takes no granted credential: its policy does not set " +
			"credential.grant: required"}
	stubGrants(t, refusal)
	pipeStdin(t, fakeGrantValue+"\n")
	var out bytes.Buffer
	err := brokerCmd(&out, good)
	var refused *injector.RefusedError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "credential.grant: required") {
		t.Fatalf("the command = %v, want the broker's refusal", err)
	}
	if strings.Contains(err.Error(), fakeGrantValue) || out.Len() != 0 {
		t.Errorf("a refused grant printed %q and failed with %v", out.String(), err)
	}

	stubGrants(t, injector.ErrNotRunning)
	pipeStdin(t, fakeGrantValue+"\n")
	err = brokerCmd(&out, good)
	if err == nil || !strings.Contains(err.Error(), "the credential broker is not running") ||
		!strings.Contains(err.Error(), "nothing was granted") {
		t.Fatalf("the command with no broker = %v, want it to say nothing was granted", err)
	}
	if strings.Contains(err.Error(), fakeGrantValue) {
		t.Errorf("the refusal repeats the credential: %v", err)
	}
}

func TestBrokerUngrant(t *testing.T) {
	_, revoked := stubGrants(t, nil)
	var out bytes.Buffer
	if err := brokerCmd(&out, []string{"ungrant", "brig-a", "g-1"}); err != nil {
		t.Fatal(err)
	}
	if len(*revoked) != 1 || (*revoked)[0] != "brig-a|g-1" {
		t.Fatalf("the broker was asked to revoke %q, want brig-a|g-1", *revoked)
	}
	for _, want := range []string{"brig-a: grant g-1 is revoked", "have ended", "are closed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output does not say %q: %q", want, out.String())
		}
	}
	for name, tc := range map[string]struct {
		args    []string
		wantErr string
	}{
		"no grant id":      {[]string{"brig-a"}, "takes a sandbox, as brig ls names it, and a grant id"},
		"nothing":          {nil, "takes a sandbox"},
		"three operands":   {[]string{"brig-a", "g-1", "g-2"}, "takes a sandbox"},
		"a flag":           {[]string{"brig-a", "g-1", "--force"}, "does not take --force"},
		"a ref":            {[]string{"claude-code@fix", "g-1"}, "not the ref"},
		"an id with a dot": {[]string{"brig-a", ".."}, "the grant id is not"},
	} {
		t.Run(name, func(t *testing.T) {
			_, revoked := stubGrants(t, nil)
			err := brokerCmd(&out, append([]string{"ungrant"}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("the command = %v, want an error naming %q", err, tc.wantErr)
			}
			if len(*revoked) != 0 {
				t.Errorf("the broker was asked to revoke %q for a refused command line", *revoked)
			}
		})
	}

	// A broker that is not running holds no grant, which is what was asked
	// for, so the command says so and does not fail.
	stubGrants(t, injector.ErrNotRunning)
	out.Reset()
	if err := brokerCmd(&out, []string{"ungrant", "brig-a", "g-1"}); err != nil ||
		!strings.Contains(out.String(), "holds no grant") {
		t.Errorf("ungrant with no broker = %q, %v, want it to say the broker holds no grant", out.String(), err)
	}
	notFound := &injector.RefusedError{Status: http.StatusNotFound, Message: "sandbox brig-a has no grant g-1"}
	stubGrants(t, notFound)
	if err := brokerCmd(&out, []string{"ungrant", "brig-a", "g-1"}); err == nil ||
		!strings.Contains(err.Error(), "has no grant g-1") {
		t.Errorf("ungrant of a grant that is gone = %v, want the broker's refusal", err)
	}
}
