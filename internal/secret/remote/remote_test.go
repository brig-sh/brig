package remote_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
	"github.com/brig-sh/brig/internal/secret/remote"
	"github.com/brig-sh/brig/internal/secret/remote/remotetest"
)

// spy is a driver that records what the adapter hands it, over the in-memory
// one, and can be made to fail every call with err.
type spy struct {
	remote.Driver
	calls int
	ctx   context.Context
	meta  remote.Meta
	err   error
}

func newSpy() *spy { return &spy{Driver: remotetest.NewMemory(remotetest.Shape{})} }

func (s *spy) Kind() string { return "spy" }

func (s *spy) Get(ctx context.Context, id string) ([]byte, remote.Meta, error) {
	s.calls++
	s.ctx = ctx
	if s.err != nil {
		return nil, remote.Meta{}, s.err
	}
	return s.Driver.Get(ctx, id)
}

func (s *spy) Put(ctx context.Context, id string, value []byte, meta remote.Meta, mode remote.Mode) error {
	s.calls++
	s.ctx, s.meta = ctx, meta
	if s.err != nil {
		return s.err
	}
	return s.Driver.Put(ctx, id, value, meta, mode)
}

func (s *spy) Delete(ctx context.Context, id string) error {
	s.calls++
	s.ctx = ctx
	if s.err != nil {
		return s.err
	}
	return s.Driver.Delete(ctx, id)
}

func (s *spy) List(ctx context.Context, prefix string) ([]remote.Entry, error) {
	s.calls++
	s.ctx = ctx
	if s.err != nil {
		return nil, s.err
	}
	return s.Driver.List(ctx, prefix)
}

func open(t *testing.T, d remote.Driver) *remote.Store {
	t.Helper()
	s, err := remote.New(d, "brig-")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewRefusesNoDriverAndABadPrefix(t *testing.T) {
	if _, err := remote.New(nil, "brig-"); err == nil {
		t.Error("New with no driver succeeded")
	}
	for _, p := range []string{"", "brig", "Brig-", "brig_"} {
		if _, err := remote.New(newSpy(), p); err == nil {
			t.Errorf("New with the prefix %q succeeded", p)
		}
	}
}

func TestKindIsTheDrivers(t *testing.T) {
	if got := open(t, newSpy()).Kind(); got != "spy" {
		t.Fatalf("Kind = %q, want the driver's", got)
	}
}

// With no context bound, every call is bounded by DefaultTimeout: a remote
// call can hang on the network, and a command would hang with it.
func TestEveryCallHasADeadlineWithNoContextBound(t *testing.T) {
	d := newSpy()
	s := open(t, d)
	calls := map[string]func(){
		"Create": func() { _ = s.Create("a", []byte("v")) },
		"Read":   func() { _, _ = s.Read("a") },
		"Update": func() { _ = s.Update("a", []byte("w")) },
		"List":   func() { _, _ = s.List() },
		"Delete": func() { _ = s.Delete("a") },
	}
	for _, name := range []string{"Create", "Read", "Update", "List", "Delete"} {
		d.ctx = nil
		start := time.Now()
		calls[name]()
		if d.ctx == nil {
			t.Fatalf("%s did not reach the driver", name)
		}
		deadline, ok := d.ctx.Deadline()
		if !ok {
			t.Fatalf("%s reached the driver with no deadline", name)
		}
		if limit := start.Add(remote.DefaultTimeout); deadline.After(limit.Add(time.Second)) {
			t.Errorf("%s: deadline %s is past DefaultTimeout", name, deadline)
		}
	}
}

type ctxKey struct{}

// A bound context reaches the driver as it is, so a caller's deadline, and
// its absence, are the caller's.
func TestWithContextReachesTheDriver(t *testing.T) {
	d := newSpy()
	ctx := context.WithValue(context.Background(), ctxKey{}, "mine")
	s := open(t, d).WithContext(ctx)
	if err := s.Create("a", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if d.ctx.Value(ctxKey{}) != "mine" {
		t.Fatal("the driver did not get the bound context")
	}
	if _, ok := d.ctx.Deadline(); ok {
		t.Fatal("the adapter put a deadline on a bound context that had none")
	}
}

// A value over the cap, a name outside the grammar, and a name too long to
// encode are refused before the driver is called, so nothing leaves the host
// to be turned away.
func TestRefusalsComeBeforeTheDriver(t *testing.T) {
	d := newSpy()
	s := open(t, d)
	over := make([]byte, remote.MaxSecretValue+1)
	err := s.Create("big", over)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprint(remote.MaxSecretValue+1)) || !strings.Contains(err.Error(), fmt.Sprint(remote.MaxSecretValue)) {
		t.Errorf("a value over the cap: %v, want the size and the cap", err)
	}
	if err := s.Write("big", over, keyring.Provenance{}, true); err == nil {
		t.Error("an update over the cap succeeded")
	}
	if err := s.Create("gh.token", []byte("v")); err == nil || err.Error() != keyring.ValidName("gh.token").Error() {
		t.Errorf("a name outside the grammar: %v, want the keyring's message", err)
	}
	long := "A" + strings.Repeat("B", 100)
	if err := s.Create(long, []byte("v")); err == nil {
		t.Error("a name too long to encode was stored")
	}
	if _, err := s.Read(long); err == nil {
		t.Error("a name too long to encode was read")
	}
	if d.calls != 0 {
		t.Fatalf("the driver was called %d times", d.calls)
	}
}

// The keyring's sentinels come back bare, so `brig secret` builds its own
// message on them, and the provider's words, here holding the value, do not
// ride along.
func TestSentinelsComeBackBare(t *testing.T) {
	d := newSpy()
	s := open(t, d)
	d.err = fmt.Errorf("provider: secret with body %q: %w", "hunter2", remote.ErrNotFound)
	if _, err := s.Read("a"); err != keyring.ErrNotFound {
		t.Errorf("Read: %v, want ErrNotFound itself", err)
	}
	if err := s.Delete("a"); err != keyring.ErrNotFound {
		t.Errorf("Delete: %v, want ErrNotFound itself", err)
	}
	d.err = fmt.Errorf("provider: %q conflicts: %w", "hunter2", remote.ErrExists)
	if err := s.Create("a", []byte("hunter2")); err != keyring.ErrExists {
		t.Errorf("Create: %v, want ErrExists itself", err)
	}
}

// A driver error that does not hold the value keeps its message, so a
// permission or quota error can still be diagnosed.
func TestADriverMessageWithoutTheValueIsKept(t *testing.T) {
	d := newSpy()
	s := open(t, d)
	d.err = errors.New("permission denied on projects/p/secrets/brig-a")
	err := s.Create("a", []byte("s3cr3t-value"))
	if err == nil || !strings.Contains(err.Error(), "permission denied on projects/p/secrets/brig-a") {
		t.Fatalf("Create: %v, want the driver's message", err)
	}
	if !strings.Contains(err.Error(), `"a"`) || !strings.Contains(err.Error(), "spy") {
		t.Errorf("Create: %v, want the name and the kind", err)
	}
	if errors.Is(err, keyring.ErrUnsupported) || errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("Create: %v matches a sentinel the driver did not return", err)
	}
	d.err = fmt.Errorf("%w: the secret manager API is not enabled", remote.ErrUnsupported)
	err = s.Create("a", []byte("s3cr3t-value"))
	if !errors.Is(err, keyring.ErrUnsupported) || strings.Count(err.Error(), keyring.ErrUnsupported.Error()) != 1 ||
		!strings.Contains(err.Error(), "the secret manager API is not enabled") {
		t.Errorf("an unsupported provider: %v", err)
	}
}

// The whole message goes when it holds the value, even a short value that
// matches by chance: a cut-out value leaves the rest of it readable.
func TestAMessageThatHoldsTheValueIsWithheld(t *testing.T) {
	d := newSpy()
	s := open(t, d)
	d.err = errors.New("bad request: payload 'abc' rejected")
	err := s.Create("a", []byte("abc"))
	if err == nil || strings.Contains(err.Error(), "abc") || strings.Contains(err.Error(), "payload") {
		t.Fatalf("Create: %v, want the driver's message withheld", err)
	}
}

// A driver that echoes a JSON request body quotes the value as encoding/json
// wrote it: `&`, `<` and `>` as \u0026, \u003c and \u003e when HTML escaping
// is on, and a control byte as \u00XX either way. Neither spelling is a Go
// quoted string, and both are withheld.
func TestAValueEchoedFromAJSONBodyIsWithheld(t *testing.T) {
	value := []byte("a&b<c>d\"e\\f\ng\x01h")
	escaped, err := json.Marshal(map[string]string{"data": string(value)})
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]string{"data": string(value)}); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"json.Marshal":               string(escaped),
		"an Encoder without escapes": strings.TrimSpace(plain.String()),
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(body, `\u0001`) {
				t.Fatalf("the body %s does not escape the control byte, so it tests nothing", body)
			}
			d := newSpy()
			s := open(t, d)
			d.err = errors.New("invalid argument: the request body was " + body)
			for op, err := range map[string]error{
				"Create": s.Create("a", value),
				"Update": s.Write("a", value, keyring.Provenance{}, true),
			} {
				if err == nil {
					t.Fatalf("%s: succeeded", op)
				}
				if strings.Contains(err.Error(), "request body") || strings.Contains(err.Error(), `\u00`) {
					t.Errorf("%s: %q, want the driver's message withheld", op, err)
				}
			}
		})
	}
}

// A call whose context ended returns the context's error, whatever the
// driver said instead.
func TestAnEndedContextWinsOverTheDriversError(t *testing.T) {
	d := newSpy()
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	s := open(t, d).WithContext(ctx)
	if _, err := s.Read("a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Read: %v, want DeadlineExceeded", err)
	}
	if d.calls != 0 {
		t.Errorf("the driver was called %d times after the context ended", d.calls)
	}

	// The driver's own timeout, on a context that has not ended, still
	// reads as a deadline.
	d.err = fmt.Errorf("provider: %w", context.DeadlineExceeded)
	if _, err := open(t, d).Read("a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Read: %v, want DeadlineExceeded", err)
	}
}

// Provenance travels as two plain strings a provider keeps as labels, tags
// or annotations.
func TestProvenanceFormat(t *testing.T) {
	d := newSpy()
	s := open(t, d)
	p := keyring.Provenance{V: keyring.ProvenanceVersion, From: "keychain:Claude Code-credentials", ExpiresAt: 1767225600000}
	if err := s.Write("a", []byte("v"), p, false); err != nil {
		t.Fatal(err)
	}
	if want := (remote.Meta{From: "keychain:Claude Code-credentials", ExpiresAt: "1767225600000"}); d.meta != want {
		t.Fatalf("meta = %+v, want %+v", d.meta, want)
	}
	if err := s.Write("b", []byte("v"), keyring.Provenance{V: keyring.ProvenanceVersion, From: "file:~/My,Tool/c.json"}, false); err != nil {
		t.Fatal(err)
	}
	if d.meta.From != keyring.SafeFrom("file:~/My,Tool/c.json") {
		t.Fatalf("From = %q, want it made safe on the way in", d.meta.From)
	}
	if err := s.Write("c", []byte("v"), keyring.Provenance{V: keyring.ProvenanceVersion}, false); err != nil {
		t.Fatal(err)
	}
	if !d.meta.IsZero() {
		t.Fatalf("a provenance with no source and no expiry wrote %+v, want nothing", d.meta)
	}
}

// Metadata anyone with write access to the provider can set is not trusted:
// a From that would not print safely, and an expiry that is not a positive
// decimal number, read as absent.
func TestProvenanceFromTheProviderIsChecked(t *testing.T) {
	m := remotetest.NewMemory(remotetest.Shape{})
	s := open(t, m)
	ctx := context.Background()
	for id, meta := range map[string]remote.Meta{
		"brig-escape":   {From: "file:\x1b[31mevil", ExpiresAt: "1767225600000"},
		"brig-long":     {From: strings.Repeat("a", 257)},
		"brig-sign":     {ExpiresAt: "+1767225600000"},
		"brig-negative": {ExpiresAt: "-5"},
		"brig-hex":      {ExpiresAt: "0x10"},
		"brig-zero":     {ExpiresAt: "0"},
		"brig-huge":     {ExpiresAt: "99999999999999999999"},
	} {
		if err := m.Put(ctx, id, []byte("v"), meta, remote.CreateOnly); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 7 {
		t.Fatalf("List: %d secrets, want 7", len(list))
	}
	for _, e := range list {
		switch e.Name {
		case "escape":
			if e.Provenance.From != "" || e.Provenance.ExpiresAt != 1767225600000 {
				t.Errorf("%s: %+v, want the From dropped and the expiry kept", e.Name, e.Provenance)
			}
		default:
			if !e.Provenance.IsZero() {
				t.Errorf("%s: %+v, want absent", e.Name, e.Provenance)
			}
		}
	}
}

// checker is a spy that has the optional Check.
type checker struct {
	*spy
	prefix   string
	checkErr error
}

func (c *checker) Check(ctx context.Context, prefix string) error {
	c.calls++
	c.ctx, c.prefix = ctx, prefix
	return c.checkErr
}

// Store.Check is the driver's Check under the store's prefix, with its error
// returned as every other call's is. A driver with no Check reports as
// before: Check returns nil and calls nothing.
func TestCheckIsTheDriversWhenItHasOne(t *testing.T) {
	plain := newSpy()
	if err := open(t, plain).Check(); err != nil || plain.calls != 0 {
		t.Fatalf("Check over a driver with none: %v, %d calls", err, plain.calls)
	}

	c := &checker{spy: newSpy()}
	s := open(t, c)
	if err := s.Check(); err != nil || c.calls != 1 || c.prefix != "brig-" {
		t.Fatalf("Check: %v, %d calls under %q", err, c.calls, c.prefix)
	}
	if _, ok := c.ctx.Deadline(); !ok {
		t.Error("Check reached the driver with no deadline")
	}
	c.checkErr = errors.New("the API answered 403: the service account has no role")
	err := s.Check()
	if err == nil || !strings.Contains(err.Error(), "403: the service account has no role") || !strings.Contains(err.Error(), "spy") {
		t.Fatalf("Check of a refusing provider: %v, want the driver's message and the kind", err)
	}
}
