package remotetest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
	"github.com/brig-sh/brig/internal/secret/remote"
)

// prompt bounds how long a call with a cancelled context may take to return.
// Generous for a real provider on a slow network; a call that honours its
// context returns at once.
const prompt = 5 * time.Second

// RunDriverConformance runs, through the adapter, every check a driver must
// pass before Brig keeps a secret in its provider. newDriver returns a driver
// for one subtest; each subtest works under a prefix of its own and deletes
// what it wrote, so a real provider can be shared.
//
// What it does not prove: that a create-only write is atomic. It checks that
// a create over an existing id is refused, which a read followed by a write
// also passes, and the in-memory driver's Upsert shape passes it that way. A
// race between two creates can only be lost by chance, so a check of it here
// would pass a weak driver on most runs. Renewal relies on the create being
// atomic (see remote.CreateOnly); a driver shows it by naming the provider's
// own conditional create in its package comment, and by a test of its own
// that two creates of one id at once leave exactly one winner.
func RunDriverConformance(t *testing.T, newDriver func(t *testing.T) remote.Driver) {
	t.Run("CreateThenRead", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		v := value(t)
		must(t, s.Create("gh-token", v))
		readIs(t, s, "gh-token", v)
	})

	t.Run("CreateOnAnExistingName", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		first, second := value(t), value(t)
		must(t, s.Create("gh-token", first))
		err := s.Create("gh-token", second)
		if !errors.Is(err, keyring.ErrExists) {
			t.Fatalf("Create over an existing name: %v, want ErrExists", err)
		}
		noValue(t, err, second)
		readIs(t, s, "gh-token", first)
	})

	t.Run("UpdateOnAMissingName", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		v := value(t)
		err := s.Update("gh-token", v)
		if !errors.Is(err, keyring.ErrNotFound) {
			t.Fatalf("Update of a missing name: %v, want ErrNotFound", err)
		}
		noValue(t, err, v)
		missing(t, s, "gh-token")
	})

	t.Run("UpdateThenRead", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		first, second := value(t), value(t)
		must(t, s.Create("gh-token", first))
		must(t, s.Update("gh-token", second))
		readIs(t, s, "gh-token", second)
	})

	t.Run("DeleteThenRead", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		must(t, s.Create("gh-token", value(t)))
		must(t, s.Delete("gh-token"))
		missing(t, s, "gh-token")
		if names := names(t, s); len(names) != 0 {
			t.Fatalf("List after Delete: %v, want nothing", names)
		}
	})

	t.Run("DeleteOnAMissingName", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		if err := s.Delete("gh-token"); !errors.Is(err, keyring.ErrNotFound) {
			t.Fatalf("Delete of a missing name: %v, want ErrNotFound", err)
		}
	})

	// A provider that deletes softly must purge the id, or say it cannot
	// yet. Reporting that the secret exists would tell the user to update a
	// secret that every other verb says is gone.
	t.Run("CreateAfterDelete", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		first, second := value(t), value(t)
		must(t, s.Create("gh-token", first))
		must(t, s.Delete("gh-token"))
		err := s.Create("gh-token", second)
		switch {
		case err == nil:
			readIs(t, s, "gh-token", second)
		case errors.Is(err, keyring.ErrExists), errors.Is(err, keyring.ErrNotFound):
			t.Fatalf("Create after Delete: %v; the driver must purge the deleted id or say why it cannot", err)
		default:
			noValue(t, err, second)
			t.Logf("Create after Delete refused, as a soft-deleting provider may: %v", err)
		}
	})

	// A provider whose create is two requests can be left with an id that
	// is there and holds no value. The subtest proves what the store makes
	// of such an id, for a driver that can leave one (see Damager): a read
	// is ErrDamaged, bare, as the keyring backends report a half-made item,
	// and not ErrNotFound, which would make renewal take a half-made
	// journal for none and then fail every create of it. A create is
	// ErrExists and does not adopt the id: two creators could both adopt it
	// and the create-only lock would break. An update writes the value and
	// heals the id, and a delete removes it.
	t.Run("DamagedID", func(t *testing.T) {
		s, d, prefix := open(t, newDriver)
		dm, ok := d.(Damager)
		if !ok {
			t.Skip("the driver cannot leave an id half-made")
		}
		ctx := context.Background()
		must(t, dm.Damage(ctx, prefix+"healed"))
		must(t, dm.Damage(ctx, prefix+"gone"))
		if _, err := s.Read("healed"); err != keyring.ErrDamaged {
			t.Fatalf("Read of a damaged id: %v, want keyring.ErrDamaged, bare", err)
		}
		v := value(t)
		if err := s.Create("healed", v); !errors.Is(err, keyring.ErrExists) {
			t.Fatalf("Create over a damaged id: %v, want ErrExists", err)
		}
		if _, err := s.Read("healed"); !errors.Is(err, keyring.ErrDamaged) {
			t.Fatalf("Read after a refused create: %v, want ErrDamaged still", err)
		}
		must(t, s.Update("healed", v))
		readIs(t, s, "healed", v)
		must(t, s.Delete("gone"))
		missing(t, s, "gone")
	})

	// The strictest provider compares ids without case. Two names that
	// differ only by case, or by _ against -, are two secrets.
	t.Run("NamesThatDifferOnlyByCase", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		group := []string{"gh-token", "GH-token", "Gh-Token", "gh_token", "GH_TOKEN"}
		values := map[string][]byte{}
		for _, n := range group {
			values[n] = value(t)
			must(t, s.Create(n, values[n]))
		}
		for _, n := range group {
			readIs(t, s, n, values[n])
		}
		must(t, s.Update("GH-token", values["gh-token"]))
		readIs(t, s, "Gh-Token", values["Gh-Token"])
		must(t, s.Delete("gh_token"))
		readIs(t, s, "GH_TOKEN", values["GH_TOKEN"])
		missing(t, s, "gh_token")
		want := []string{"GH-token", "GH_TOKEN", "Gh-Token", "gh-token"}
		if got := names(t, s); !slices.Equal(got, want) {
			t.Fatalf("List: %v, want %v", got, want)
		}
	})

	// A renewal journal is a store name of its own beside its base name, and
	// List shows neither the journal nor anything that spells one.
	t.Run("JournalBesideItsBaseName", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		journal := keyring.JournalName("gh-token")
		base, jv := value(t), value(t)
		must(t, s.Create("gh-token", base))
		must(t, s.Create(journal, jv))
		readIs(t, s, "gh-token", base)
		readIs(t, s, journal, jv)
		if got := names(t, s); !slices.Equal(got, []string{"gh-token"}) {
			t.Fatalf("List: %v, want only the base name", got)
		}
		must(t, s.Delete("gh-token"))
		readIs(t, s, journal, jv)
		must(t, s.Delete(journal))
		missing(t, s, journal)
	})

	t.Run("ValueAtTheCapAndOneByteOver", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		at := bytes.Repeat([]byte{'v'}, remote.MaxSecretValue)
		must(t, s.Create("at-cap", at))
		readIs(t, s, "at-cap", at)
		over := bytes.Repeat([]byte{'w'}, remote.MaxSecretValue+1)
		err := s.Create("over-cap", over)
		if err == nil {
			t.Fatal("Create of a value one byte over the cap succeeded")
		}
		for _, want := range []string{strconv.Itoa(remote.MaxSecretValue + 1), strconv.Itoa(remote.MaxSecretValue)} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error %q does not state %s", err, want)
			}
		}
		noValue(t, err, over)
		missing(t, s, "over-cap")
		if err := s.Update("at-cap", over); err == nil {
			t.Fatal("Update with a value one byte over the cap succeeded")
		}
		readIs(t, s, "at-cap", at)
	})

	// A renewal journal holds its secret's document in base64, so it keeps
	// the full cap, and a secret's cap leaves room for it. The provider
	// must take a journal at the full cap.
	t.Run("JournalAtTheFullCapAndOneByteOver", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		journal := keyring.JournalName("at-cap")
		at := bytes.Repeat([]byte{'j'}, remote.MaxValue)
		must(t, s.Create(journal, at))
		readIs(t, s, journal, at)
		must(t, s.Update(journal, at))
		over := bytes.Repeat([]byte{'k'}, remote.MaxValue+1)
		err := s.Update(journal, over)
		if err == nil {
			t.Fatal("Update of a journal one byte over the full cap succeeded")
		}
		for _, want := range []string{strconv.Itoa(remote.MaxValue + 1), strconv.Itoa(remote.MaxValue)} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error %q does not state %s", err, want)
			}
		}
		noValue(t, err, over)
		readIs(t, s, journal, at)
	})

	// List returns names, decoded, and never a value: neither the adapter's
	// Secret nor the driver's Entry has a field that could hold one, so what
	// is checked is that ids come back as names and that an id Brig did not
	// write is skipped.
	t.Run("ListSkipsForeignIDs", func(t *testing.T) {
		s, d, prefix := open(t, newDriver)
		must(t, s.Create("b-token", value(t)))
		must(t, s.Create("a-token", value(t)))
		ctx := context.Background()
		foreign := []string{
			prefix + "9token",               // a name that starts with a digit
			prefix + "a-9",                  // an escape the codec never writes
			prefix + "a-",                   // an escape cut short
			prefix + "a-1-1",                // a journal's journal
			prefix + "a-1",                  // a journal, which List never shows
			strings.ToUpper(prefix) + "abc", // not the canonical spelling
		}
		for _, id := range foreign {
			plant(t, d, id)
		}
		if got := names(t, s); !slices.Equal(got, []string{"a-token", "b-token"}) {
			t.Fatalf("List: %v, want [a-token b-token]", got)
		}
		entries, err := d.List(ctx, prefix)
		must(t, err)
		if len(entries) < 2 {
			t.Fatalf("the driver lists %d ids under %s, want at least the two the store wrote", len(entries), prefix)
		}
	})

	t.Run("ReadIsTheProvidersCurrentValue", func(t *testing.T) {
		s, d, prefix := open(t, newDriver)
		must(t, s.Create("gh-token", value(t)))
		later := value(t)
		must(t, d.Put(context.Background(), prefix+"gh--token", later, remote.Meta{}, remote.UpdateOnly))
		readIs(t, s, "gh-token", later)
	})

	t.Run("ProvenanceRoundTrip", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		p := keyring.Provenance{
			V:         keyring.ProvenanceVersion,
			From:      "file:~/.claude/.credentials.json",
			ExpiresAt: 1767225600000,
		}
		must(t, s.Write("imported", value(t), p, false))
		if got := provenance(t, s, "imported"); got != p {
			t.Fatalf("provenance after Write: %+v, want %+v", got, p)
		}
		expiry := keyring.Provenance{V: keyring.ProvenanceVersion, ExpiresAt: 1767225600001}
		must(t, s.Write("imported", value(t), expiry, true))
		if got := provenance(t, s, "imported"); got != expiry {
			t.Fatalf("provenance after an update: %+v, want %+v", got, expiry)
		}
		must(t, s.Update("imported", value(t)))
		if got := provenance(t, s, "imported"); !got.IsZero() {
			t.Fatalf("provenance after an Update that carries none: %+v, want absent", got)
		}
	})

	t.Run("AbsentProvenance", func(t *testing.T) {
		s, _, _ := open(t, newDriver)
		must(t, s.Create("by-hand", value(t)))
		if got := provenance(t, s, "by-hand"); !got.IsZero() {
			t.Fatalf("provenance of a hand-created secret: %+v, want absent", got)
		}
		must(t, s.Write("zero", value(t), keyring.Provenance{}, false))
		if got := provenance(t, s, "zero"); !got.IsZero() {
			t.Fatalf("provenance written as absent: %+v, want absent", got)
		}
	})

	// The adapter stops a call whose context has ended before it reaches the
	// driver, so the driver is also called directly: a driver that ignored
	// its context would hold a caller past a deadline the moment the
	// context ends during a call rather than before it.
	t.Run("CancelledContext", func(t *testing.T) {
		s, d, prefix := open(t, newDriver)
		// Kept, to compare at the end: a driver that sends its request and
		// only then looks at the context returns context.Canceled having
		// already written.
		kept := value(t)
		must(t, s.Create("gh-token", kept))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c := s.WithContext(ctx)
		calls := map[string]func() error{
			"Read":   func() error { _, err := c.Read("gh-token"); return err },
			"Create": func() error { return c.Create("other", value(t)) },
			"Update": func() error { return c.Update("gh-token", value(t)) },
			"Delete": func() error { return c.Delete("gh-token") },
			"List":   func() error { _, err := c.List(); return err },
			"driver Get": func() error {
				_, _, err := d.Get(ctx, prefix+"gh--token")
				return err
			},
			"driver Put": func() error {
				return d.Put(ctx, prefix+"gh--token", value(t), remote.Meta{}, remote.UpdateOnly)
			},
			"driver Delete": func() error { return d.Delete(ctx, prefix+"gh--token") },
			"driver List": func() error {
				_, err := d.List(ctx, prefix)
				return err
			},
		}
		for name, call := range calls {
			start := time.Now()
			err := call()
			if took := time.Since(start); took > prompt {
				t.Errorf("%s with a cancelled context took %s", name, took)
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s with a cancelled context: %v, want context.Canceled", name, err)
			}
		}
		readIs(t, s, "gh-token", kept)
		missing(t, s, "other")
	})

	// A driver error can quote what the driver sent. This driver quotes the
	// value in every form a request would carry it in; the adapter must
	// return none of them, and must not hand the driver's error to
	// errors.As either.
	t.Run("AnErrorCarriesNoValue", func(t *testing.T) {
		d := newDriver(t)
		echo := &echoDriver{Driver: d}
		s, prefix := store(t, echo)
		cleanup(t, d, prefix)
		// The bytes that a JSON string and a Go quoted string spell
		// differently, so an echo of each form is a distinct spelling.
		v := append(value(t), "&<>\"\\\n\x01"...)
		// Each JSON spelling is echoed alone too, so the adapter is seen to
		// catch it and not only the forms beside it.
		for _, form := range []echoForm{echoAll, echoJSON, echoJSONNoHTML} {
			echo.form = form
			for name, err := range map[string]error{
				"Create": s.Create("gh-token", v),
				"Write":  s.Write("gh-token", v, keyring.Provenance{}, true),
			} {
				if err == nil {
					t.Fatalf("%s through an echoing driver succeeded", name)
				}
				noValue(t, err, v)
				var e *echoError
				if errors.As(err, &e) {
					t.Errorf("%s: the driver's error, with the value in it, is reachable through errors.As", name)
				}
			}
		}
		echo.form = echoAll
		echo.unsupported = true
		err := s.Create("gh-token", v)
		if !errors.Is(err, keyring.ErrUnsupported) {
			t.Errorf("an unsupported provider: %v, want ErrUnsupported", err)
		}
		noValue(t, err, v)

		echo.unsupported, echo.onRead = false, true
		got := append(value(t), "&<>\"\\\n\x01"...)
		plantValue(t, d, prefix+"read", got)
		_, err = s.Read("read")
		if err == nil {
			t.Fatal("Read through an echoing driver succeeded")
		}
		noValue(t, err, got)
	})
}

// Damager is a driver that can leave an id there with no value, as a
// provider whose create is two requests does when the process stops between
// them. RunDriverConformance checks what the store makes of such an id with
// a driver that implements it, and skips that check otherwise. A test can
// wrap a real driver whose provider it fakes to implement it.
type Damager interface {
	remote.Driver
	// Damage leaves id there with no value, whether or not it was there.
	Damage(ctx context.Context, id string) error
}

// open returns a store over a new driver under a prefix of its own, the
// driver, and the prefix. What the subtest writes is deleted when it ends.
func open(t *testing.T, newDriver func(t *testing.T) remote.Driver) (*remote.Store, remote.Driver, string) {
	t.Helper()
	d := newDriver(t)
	s, prefix := store(t, d)
	cleanup(t, d, prefix)
	return s, d, prefix
}

// store returns a store over d under a random prefix, so two runs against one
// real provider do not meet.
func store(t *testing.T, d remote.Driver) (*remote.Store, string) {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	prefix := "brigtest-" + hex.EncodeToString(b) + "-"
	s, err := remote.New(d, prefix)
	if err != nil {
		t.Fatal(err)
	}
	return s, prefix
}

// cleanup deletes every id under prefix when the test ends, through the
// driver, so the foreign ids a subtest planted go too.
func cleanup(t *testing.T, d remote.Driver, prefix string) {
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), remote.DefaultTimeout)
		defer cancel()
		entries, err := d.List(ctx, prefix)
		if err != nil {
			t.Errorf("cleaning up %s: %v", prefix, err)
			return
		}
		for _, e := range entries {
			if err := d.Delete(ctx, e.ID); err != nil && !errors.Is(err, remote.ErrNotFound) {
				t.Errorf("cleaning up %s: %v", e.ID, err)
			}
		}
	})
}

// plant writes id through the driver, as another program would, and deletes
// it by its exact id when the test ends.
//
// cleanup cannot be relied on for it. It lists under the prefix as the
// codec spells it, in lower case, and an id planted in another case or
// outside the codec is not under that prefix on a provider that compares ids
// with case: every run against such a provider left the upper-case id
// behind.
func plant(t *testing.T, d remote.Driver, id string) {
	t.Helper()
	plantValue(t, d, id, value(t))
}

// plantValue is plant with the value given.
func plantValue(t *testing.T, d remote.Driver, id string, v []byte) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), remote.DefaultTimeout)
		defer cancel()
		if err := d.Delete(ctx, id); err != nil && !errors.Is(err, remote.ErrNotFound) {
			t.Errorf("cleaning up %s: %v", id, err)
		}
	})
	must(t, d.Put(context.Background(), id, v, remote.Meta{}, remote.CreateOnly))
}

// value returns a value no other call writes, so a read that returns another
// name's value, or a stale one, fails.
func value(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return []byte("value-" + hex.EncodeToString(b))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// readIs fails unless name reads as want. A nil want only checks that the
// read succeeds.
func readIs(t *testing.T, s keyring.Store, name string, want []byte) {
	t.Helper()
	got, err := s.Read(name)
	if err != nil {
		t.Fatalf("Read %s: %v", name, err)
	}
	if want != nil && !bytes.Equal(got, want) {
		t.Fatalf("Read %s: a %d-byte value that is not the %d bytes written", name, len(got), len(want))
	}
}

func missing(t *testing.T, s keyring.Store, name string) {
	t.Helper()
	if _, err := s.Read(name); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Read %s: %v, want ErrNotFound", name, err)
	}
}

func names(t *testing.T, s keyring.Store) []string {
	t.Helper()
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name)
	}
	return out
}

func provenance(t *testing.T, s keyring.Store, name string) keyring.Provenance {
	t.Helper()
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Name == name {
			return e.Provenance
		}
	}
	t.Fatalf("List does not show %s", name)
	return keyring.Provenance{}
}

// noValue fails if err spells v in any form a driver would send it in.
func noValue(t *testing.T, err error, v []byte) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	q := strconv.Quote(string(v))
	for _, form := range []string{
		string(v),
		base64.StdEncoding.EncodeToString(v),
		base64.RawURLEncoding.EncodeToString(v),
		hex.EncodeToString(v),
		q[1 : len(q)-1],
		jsonString(v, true),
		jsonString(v, false),
	} {
		if strings.Contains(msg, form) {
			t.Fatalf("the error carries the value: %q", msg)
		}
	}
}

// jsonString is v as encoding/json spells it inside a string, without the
// quotes, with HTML escaping on (json.Marshal) or off (an Encoder with
// SetEscapeHTML(false)). A driver that sends JSON may echo either.
func jsonString(v []byte, escapeHTML bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(string(v)); err != nil {
		panic(err)
	}
	s := strings.TrimSuffix(b.String(), "\n")
	return s[1 : len(s)-1]
}

// echoDriver is a driver whose writes fail with an error that quotes the
// value, and, with onRead, whose reads do too.
type echoDriver struct {
	remote.Driver
	unsupported bool
	onRead      bool
	form        echoForm
}

// echoForm is which spellings of the value an echoing driver's error holds.
type echoForm int

const (
	// echoAll is the bytes as a Go quoted string, base64 and hex.
	echoAll echoForm = iota
	// echoJSON is a JSON request body as json.Marshal writes it.
	echoJSON
	// echoJSONNoHTML is one written by an Encoder with SetEscapeHTML(false).
	echoJSONNoHTML
)

// jsonBody is the request body {"data": v} as an encoder writes it, with
// HTML escaping on or off. The encoder writes the whole body: quoting the
// value by hand would be the wrong way to build one, and reads as such to a
// code scanner.
func jsonBody(v []byte, escapeHTML bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(struct {
		Data string `json:"data"`
	}{string(v)}); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

type echoError struct{ msg string }

func (e *echoError) Error() string { return e.msg }

func echo(value []byte, form echoForm) error {
	switch form {
	case echoJSON:
		return &echoError{msg: "provider refused the request body " + jsonBody(value, true)}
	case echoJSONNoHTML:
		return &echoError{msg: "provider refused the request body " + jsonBody(value, false)}
	}
	return &echoError{msg: fmt.Sprintf("provider refused the request body {\"data\":%q} (%s, %x, %s)",
		value, base64.StdEncoding.EncodeToString(value), value, base64.RawURLEncoding.EncodeToString(value))}
}

func (d *echoDriver) Put(_ context.Context, _ string, value []byte, _ remote.Meta, _ remote.Mode) error {
	if d.unsupported {
		return fmt.Errorf("%w: %w", remote.ErrUnsupported, echo(value, d.form))
	}
	return fmt.Errorf("writing: %w", echo(value, d.form))
}

func (d *echoDriver) Get(ctx context.Context, id string) ([]byte, remote.Meta, error) {
	value, meta, err := d.Driver.Get(ctx, id)
	if err != nil || !d.onRead {
		return value, meta, err
	}
	return value, meta, fmt.Errorf("decoding the response: %w", echo(value, d.form))
}
