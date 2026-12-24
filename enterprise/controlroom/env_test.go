package controlroom

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// pollServer answers every poll with answer and keeps each request body.
func pollServer(t *testing.T, answer string) (*Client, *[][]byte) {
	t.Helper()
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		bodies = append(bodies, data)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, &bodies
}

// The laptop agent's poll body is unchanged: no capabilities key at all, so
// the deployment's record is what it always was for it.
func TestPollWithoutCapabilitiesSendsOnlyTheWait(t *testing.T) {
	c, bodies := pollServer(t, `{"commands":[]}`)
	if _, err := c.PollCommands(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PollCommandsWith(context.Background(), []string{}); err != nil {
		t.Fatal(err)
	}
	for i, b := range *bodies {
		if string(b) != `{"wait_s":25}` {
			t.Errorf("poll %d body = %s", i, b)
		}
	}
}

func TestPollAnnouncesCapabilities(t *testing.T) {
	c, bodies := pollServer(t, `{"commands":[]}`)
	if _, err := c.PollCommandsWith(context.Background(), []string{CapabilitySandboxPolicy}); err != nil {
		t.Fatal(err)
	}
	if got := string((*bodies)[0]); got != `{"wait_s":25,"capabilities":["sandbox_policy"]}` {
		t.Errorf("body = %s", got)
	}
}

// More capabilities than the deployment takes are refused before any request.
func TestPollWithTooManyCapabilitiesSendsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "k3y", nil)
	caps := make([]string, MaxCapabilities+1)
	for i := range caps {
		caps[i] = fmt.Sprintf("cap%d", i)
	}
	if _, err := c.PollCommandsWith(context.Background(), caps); !errors.Is(err, ErrTooManyCapabilities) {
		t.Errorf("err = %v", err)
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests", hits.Load())
	}
}

const secretValue = "s3cr3t-v4lue-never-shown"

func TestPollDecodesACommandsEnv(t *testing.T) {
	c, _ := pollServer(t, `{"commands":[{"id":"c1","statement":"c3Q=","signature":"c2c=","env":{"API_KEY":"`+secretValue+`","OTHER":""}},{"id":"c2","statement":"c3Q=","signature":"c2c="},{"id":"c3","statement":"c3Q=","signature":"c2c=","env":null}]}`)
	cmds, err := c.PollCommands(context.Background())
	if err != nil || len(cmds) != 3 {
		t.Fatalf("commands = %d, err = %v", len(cmds), err)
	}
	env := cmds[0].Env
	if len(env) != 2 || env["API_KEY"] != secretValue || env["OTHER"] != "" {
		t.Errorf("env names = %v", env.Names())
	}
	// An absent env leaves the map nil. A null one leaves it empty, so that an
	// env key after it is seen as a second object.
	if cmds[1].Env != nil || cmds[2].Env == nil || len(cmds[2].Env) != 0 {
		t.Errorf("an absent or null env decoded to %#v and %#v", cmds[1].Env, cmds[2].Env)
	}
}

// Every way the standard library prints, logs or encodes the map or a Command
// holding it keeps the value out.
func TestEnvValuesNeverShowAValue(t *testing.T) {
	env := EnvValues{"API_KEY": secretValue}
	cmd := Command{ID: "c1", Env: env}
	var outs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10v", "%T"} {
		outs = append(outs, fmt.Sprintf(verb, env), fmt.Sprintf(verb, cmd), fmt.Sprintf(verb, &cmd), fmt.Sprintf(verb, []Command{cmd}))
	}
	outs = append(outs, env.String(), env.GoString(), fmt.Sprint(env), fmt.Sprintln(cmd))
	if !strings.Contains(fmt.Sprintf("%v", env), "API_KEY") {
		t.Errorf("%%v = %v, want the name shown", env)
	}

	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
		l := slog.New(h)
		l.Info("poll", "env", env, "cmd", cmd)
		l.Info("poll", slog.Any("env", env))
	}
	outs = append(outs, buf.String())

	for _, out := range outs {
		if strings.Contains(out, secretValue) {
			t.Errorf("a value leaked: %s", out)
		}
	}

	for name, enc := range map[string]func() ([]byte, error){
		"json env":     func() ([]byte, error) { return json.Marshal(env) },
		"json command": func() ([]byte, error) { return json.Marshal(cmd) },
		"json map key": func() ([]byte, error) { return json.Marshal(map[string]any{"e": env}) },
		"text":         env.MarshalText,
		"xml":          func() ([]byte, error) { return xml.Marshal(cmd) },
	} {
		data, err := enc()
		if err == nil || bytes.Contains(data, []byte(secretValue)) {
			t.Errorf("%s: encoded %q, err = %v", name, data, err)
		}
	}
	// A Command with no values still encodes, as fake deployments do.
	if _, err := json.Marshal(Command{ID: "c1"}); err != nil {
		t.Errorf("a Command with no env: %v", err)
	}
}

func TestMalformedEnvIsRefused(t *testing.T) {
	for _, env := range []string{
		`"API_KEY"`,
		`["API_KEY"]`,
		`1`,
		`{"API_KEY":1}`,
		`{"API_KEY":null}`,
		`{"API_KEY":{"v":"x"}}`,
		`{"API_KEY":["` + secretValue + `"]}`,
		`{"API_KEY":"` + secretValue + `","API_KEY":"other"}`,
	} {
		var cmd Command
		err := json.Unmarshal([]byte(`{"id":"c1","env":`+env+`}`), &cmd)
		if !errors.Is(err, ErrEnvMalformed) {
			t.Errorf("%s: err = %v", env, err)
			continue
		}
		if strings.Contains(err.Error(), secretValue) {
			t.Errorf("%s: the error names the value: %v", env, err)
		}
	}
}

// encoding/json matches keys without regard to case, so one command can carry
// two env objects. Neither is used: the second would replace the first.
func TestASecondEnvObjectIsRefused(t *testing.T) {
	for _, second := range []string{
		`"ENV":{"B":"` + secretValue + `"}`,
		`"env":{"B":"` + secretValue + `"}`,
		`"ENV":{}`,
		`"ENV":null`,
	} {
		var cmd Command
		err := json.Unmarshal([]byte(`{"id":"c1","env":{"A":"`+secretValue+`"},`+second+`}`), &cmd)
		if !errors.Is(err, ErrEnvMalformed) || !strings.Contains(err.Error(), "more than once") {
			t.Errorf("%s: err = %v", second, err)
			continue
		}
		if strings.Contains(err.Error(), secretValue) {
			t.Errorf("%s: the error names the value: %v", second, err)
		}
	}

	// A first env of null is an env key too, so an object after it is a second.
	for _, answer := range []string{
		`{"id":"c1","env":null,"ENV":{"A":"` + secretValue + `"}}`,
		`{"id":"c1","env":null,"env":{"A":"` + secretValue + `"}}`,
		`{"id":"c1","env":null,"ENV":null}`,
	} {
		var cmd Command
		err := json.Unmarshal([]byte(answer), &cmd)
		if !errors.Is(err, ErrEnvMalformed) || !strings.Contains(err.Error(), "more than once") {
			t.Errorf("%s: err = %v, names = %v", answer, err, cmd.Env.Names())
		}
	}

	var cmd Command
	if err := json.Unmarshal([]byte(`{"id":"c1","env":{"A":"x"}}`), &cmd); err != nil || len(cmd.Env) != 1 || cmd.Env["A"] != "x" {
		t.Errorf("one env object: names = %v, err = %v", cmd.Env.Names(), err)
	}
}

// Each command of a poll answer, and each poll, decodes into a fresh Command,
// so the refusal of a second env object does not reach a normal answer.
func TestPollDecodesTheEnvOfEveryCommand(t *testing.T) {
	c, _ := pollServer(t, `{"commands":[{"id":"c1","env":{"A":"1"}},{"id":"c2","env":{"A":"2","B":"3"}}]}`)
	for poll := range 2 {
		cmds, err := c.PollCommands(context.Background())
		if err != nil || len(cmds) != 2 {
			t.Fatalf("poll %d: commands = %d, err = %v", poll, len(cmds), err)
		}
		if a, b := cmds[0].Env, cmds[1].Env; len(a) != 1 || a["A"] != "1" || len(b) != 2 || b["A"] != "2" || b["B"] != "3" {
			t.Errorf("poll %d: env names = %v and %v", poll, a.Names(), b.Names())
		}
	}
}

// A repeated commands key would decode the second array over the first, and
// give c2 the env of c1. The answer is refused, an exact repeat included.
func TestPollRefusesASecondCommandsKey(t *testing.T) {
	const first = `{"commands":[{"id":"c1","env":{"A":"` + secretValue + `"}}],`
	for _, second := range []string{
		`"COMMANDS":[{"id":"c2"}]}`,
		`"commands":[{"id":"c2"}]}`,
		`"other":1,"Commands":[]}`,
		`"COMMANDS":null}`,
	} {
		c, _ := pollServer(t, first+second)
		cmds, err := c.PollCommands(context.Background())
		if !errors.Is(err, ErrPollMalformed) || !strings.Contains(err.Error(), "more than once") {
			t.Errorf("%s: err = %v", second, err)
			continue
		}
		if len(cmds) != 0 {
			t.Errorf("%s: %d commands came with the error", second, len(cmds))
		}
		if strings.Contains(err.Error(), secretValue) {
			t.Errorf("%s: the error names the value: %v", second, err)
		}
	}
}

// The refusal does not reach an answer with one commands key or none.
func TestPollTakesAtMostOneCommandsKey(t *testing.T) {
	for answer, want := range map[string]int{
		`{"other":{"commands":[]},"commands":[{"id":"c1"}]}`: 1,
		`{"COMMANDS":[{"id":"c1"},{"id":"c2"}]}`:             2,
		`{"commands":[]}`:                                    0,
		`{"commands":null}`:                                  0,
		`{}`:                                                 0,
		`null`:                                               0,
		``:                                                   0,
	} {
		c, _ := pollServer(t, answer)
		cmds, err := c.PollCommands(context.Background())
		if err != nil || len(cmds) != want {
			t.Errorf("%s: commands = %d, want %d, err = %v", answer, len(cmds), want, err)
		}
	}
	c, _ := pollServer(t, `[]`)
	if _, err := c.PollCommands(context.Background()); !errors.Is(err, ErrPollMalformed) {
		t.Errorf("an array answer: err = %v", err)
	}
}

// encoding/gob uses none of the JSON or text methods, so EnvValues refuses it
// on its own: a gob of the map, or of a Command that holds it, would carry
// every value in clear.
func TestEnvValuesRefuseGob(t *testing.T) {
	env := EnvValues{"TOKEN": secretValue}
	for name, v := range map[string]any{"map": env, "command": Command{ID: "c1", Env: env}} {
		var buf bytes.Buffer
		err := gob.NewEncoder(&buf).Encode(v)
		if !errors.Is(err, ErrEnvEncode) {
			t.Errorf("%s: err = %v, want ErrEnvEncode", name, err)
		}
		if strings.Contains(buf.String(), secretValue) {
			t.Errorf("%s: the gob holds the value", name)
		}
	}
}

// An env of null decodes to an empty map and not a nil one. It holds no value,
// so the Command gob-encodes as one with no env key does, and decodes again.
func TestACommandWithoutEnvValuesGobEncodes(t *testing.T) {
	for _, answer := range []string{`{"id":"c1","env":null}`, `{"id":"c1","env":{}}`, `{"id":"c1"}`} {
		var cmd, got Command
		if err := json.Unmarshal([]byte(answer), &cmd); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(cmd); err != nil {
			t.Errorf("%s: encode: %v", answer, err)
			continue
		}
		if err := gob.NewDecoder(&buf).Decode(&got); err != nil || got.ID != "c1" || len(got.Env) != 0 {
			t.Errorf("%s: decoded id %q, names %v, err = %v", answer, got.ID, got.Env.Names(), err)
		}
	}
	var env EnvValues
	if err := env.GobDecode([]byte(secretValue)); !errors.Is(err, ErrEnvMalformed) || strings.Contains(err.Error(), secretValue) || env != nil {
		t.Errorf("data that holds something: err = %v, names %v", err, env.Names())
	}
}
