package keyring

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// env is a getenv over a map.
func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

// noSystem is a system keyring that fails the test if it is opened.
func noSystem(t *testing.T) func(Config) (Store, error) {
	return func(c Config) (Store, error) {
		t.Helper()
		t.Errorf("the system keyring was opened for %s", c.Service)
		return nil, errors.New("the system keyring was opened")
	}
}

// stubStore is a Store that is only ever compared by identity.
type stubStore struct{ Store }

// withRemote registers open as the gcp-secret-manager store for one test.
func withRemote(t *testing.T, open RemoteOpener) {
	t.Helper()
	old, had := remotes[StoreGCP]
	remotes[StoreGCP] = open
	t.Cleanup(func() {
		if had {
			remotes[StoreGCP] = old
		} else {
			delete(remotes, StoreGCP)
		}
	})
}

// Unset, or set to keyring, the setting is today's behaviour exactly: the
// system keyring with the caller's Config, and no remote store tried, even
// with the remote store's other settings present.
func TestSelectIsTheSystemKeyringByDefault(t *testing.T) {
	withRemote(t, func(Remote) (Store, error) {
		t.Error("the remote store was tried")
		return nil, errors.New("tried")
	})
	want := stubStore{}
	for _, v := range []string{"", StoreKeyring} {
		var got Config
		s, err := Select(Config{Service: "svc", Label: "l", Segment: SegmentSecrets},
			env(map[string]string{EnvStore: v, EnvProject: "my-project", EnvPrefix: "brig"}),
			func(c Config) (Store, error) { got = c; return want, nil })
		if err != nil || s != want {
			t.Fatalf("%s=%q: %v, %v; want the system keyring", EnvStore, v, s, err)
		}
		if got.Service != "svc" || got.Label != "l" {
			t.Errorf("%s=%q: the system keyring was opened with %+v", EnvStore, v, got)
		}
	}
}

// Every refusal names the setting that is wrong, is not ErrUnsupported (which
// callers take as "no store here" and go quiet on), and opens no keyring.
func TestSelectRefusesWithoutFallingBack(t *testing.T) {
	withRemote(t, func(Remote) (Store, error) { return nil, errors.New("cannot reach the metadata server") })
	full := map[string]string{EnvStore: StoreGCP, EnvProject: "my-project", EnvPrefix: "brig"}
	cases := []struct {
		name string
		vars map[string]string
		cfg  Config
		want []string
	}{
		{"unknown store", map[string]string{EnvStore: "vault"}, Config{Segment: SegmentSecrets},
			[]string{EnvStore, `"vault"`, StoreKeyring, StoreGCP}},
		{"a spelling that is not the value", map[string]string{EnvStore: "Keyring"}, Config{Segment: SegmentSecrets},
			[]string{EnvStore, `"Keyring"`}},
		{"no project", map[string]string{EnvStore: StoreGCP}, Config{Segment: SegmentSecrets},
			[]string{EnvStore, EnvProject}},
		{"no prefix", map[string]string{EnvStore: StoreGCP, EnvProject: "my-project"}, Config{Segment: SegmentSecrets},
			[]string{EnvStore, StoreGCP, EnvPrefix, "no default", "prefix of its own", "host record"}},
		{"an empty prefix", map[string]string{EnvStore: StoreGCP, EnvProject: "my-project", EnvPrefix: ""},
			Config{Segment: SegmentHost}, []string{EnvPrefix, "no default"}},
		{"upper-case prefix", map[string]string{EnvStore: StoreGCP, EnvProject: "p", EnvPrefix: "Brig"},
			Config{Segment: SegmentSecrets}, []string{EnvPrefix, `"Brig"`}},
		{"prefix with an underscore", map[string]string{EnvStore: StoreGCP, EnvProject: "p", EnvPrefix: "brig_x"},
			Config{Segment: SegmentSecrets}, []string{EnvPrefix}},
		{"prefix ending in -", map[string]string{EnvStore: StoreGCP, EnvProject: "p", EnvPrefix: "brig-"},
			Config{Segment: SegmentSecrets}, []string{EnvPrefix}},
		{"prefix holding a -", map[string]string{EnvStore: StoreGCP, EnvProject: "p", EnvPrefix: "brig-s"},
			Config{Segment: SegmentSecrets}, []string{EnvPrefix, `"brig-s"`}},
		{"prefix from a digit", map[string]string{EnvStore: StoreGCP, EnvProject: "p", EnvPrefix: "1brig"},
			Config{Segment: SegmentSecrets}, []string{EnvPrefix}},
		{"long prefix", map[string]string{EnvStore: StoreGCP, EnvProject: "p", EnvPrefix: strings.Repeat("a", maxPrefix+1)},
			Config{Segment: SegmentSecrets}, []string{EnvPrefix}},
		{"no segment", full, Config{Service: "svc"}, []string{EnvStore, "svc"}},
		{"a segment that is not one of brig's", full, Config{Service: "svc", Segment: "x"}, []string{EnvStore}},
		{"unreachable", full, Config{Segment: SegmentSecrets},
			[]string{EnvStore, StoreGCP, EnvProject, "my-project", "cannot reach the metadata server"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := Select(c.cfg, env(c.vars), noSystem(t))
			if err == nil {
				t.Fatalf("Select succeeded with %v", s)
			}
			if errors.Is(err, ErrUnsupported) {
				t.Errorf("%v matches ErrUnsupported, which callers read as no store at all", err)
			}
			var se *SettingError
			if !errors.As(err, &se) {
				t.Errorf("%v is not a SettingError", err)
			}
			if strings.Contains(err.Error(), "\n") {
				t.Errorf("the error is more than one line: %q", err)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the error %q does not say %q", err, w)
				}
			}
		})
	}
}

// A binary built without the driver says so rather than opening the keyring.
func TestSelectRefusesAStoreThisBinaryLacks(t *testing.T) {
	old, had := remotes[StoreGCP]
	delete(remotes, StoreGCP)
	t.Cleanup(func() {
		if had {
			remotes[StoreGCP] = old
		}
	})
	_, err := Select(Config{Segment: SegmentSecrets},
		env(map[string]string{EnvStore: StoreGCP, EnvProject: "my-project", EnvPrefix: "brig"}), noSystem(t))
	if err == nil || !strings.Contains(err.Error(), "built without") {
		t.Fatalf("Select with no driver registered: %v", err)
	}
}

// Each service gets its own id prefix under the configured one, and none of
// them begins another, so a List of one service never sees another's ids.
func TestEachServiceHasItsOwnIDPrefix(t *testing.T) {
	var got []string
	withRemote(t, func(r Remote) (Store, error) {
		if r.Project != "my-project" {
			t.Errorf("the opener got the project %q", r.Project)
		}
		got = append(got, r.IDPrefix)
		return stubStore{}, nil
	})
	for _, seg := range []string{SegmentSecrets, SegmentLogin, SegmentHost} {
		if _, err := Select(Config{Segment: seg},
			env(map[string]string{EnvStore: StoreGCP, EnvProject: "my-project", EnvPrefix: "brig"}), noSystem(t)); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"brig-s-", "brig-l-", "brig-h-"}
	for i := range want {
		if i >= len(got) || got[i] != want[i] {
			t.Fatalf("id prefixes %v, want %v", got, want)
		}
	}
	for i, a := range got {
		for j, b := range got {
			if i != j && strings.HasPrefix(a, b) {
				t.Errorf("%s begins with %s: one service would list the other's ids", a, b)
			}
		}
	}
	got = nil
	if _, err := Select(Config{Segment: SegmentLogin},
		env(map[string]string{EnvStore: StoreGCP, EnvProject: "my-project", EnvPrefix: "brigprod2"}), noSystem(t)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "brigprod2-l-" {
		t.Fatalf("id prefix under a configured prefix: %v", got)
	}
}

// The id prefixes of two different configured prefixes never nest, whatever
// the services. A `-` inside a prefix would let them: "brig" and "brig-s"
// give "brig-s-" and "brig-s-s-". So no valid prefix holds one, and the
// first `-` of an id always ends its prefix.
func TestIDPrefixesOfTwoPrefixesNeverNest(t *testing.T) {
	prefixes := []string{"brig", "brigs", "brigsl", "b", "brig2", "prod", "prodbrig"}
	segments := []string{SegmentSecrets, SegmentLogin, SegmentHost}
	type made struct{ prefix, id string }
	var all []made
	for _, p := range prefixes {
		if err := validPrefix(p); err != nil {
			t.Fatalf("validPrefix(%q): %v", p, err)
		}
		for _, seg := range segments {
			all = append(all, made{p, p + "-" + seg + "-"})
		}
	}
	for _, a := range all {
		for _, b := range all {
			if a.id != b.id && strings.HasPrefix(a.id, b.id) {
				t.Errorf("the id prefix %q (prefix %q) begins with %q (prefix %q)", a.id, a.prefix, b.id, b.prefix)
			}
		}
	}
	for _, p := range []string{"brig-s", "a-b", "brig-"} {
		if validPrefix(p) == nil {
			t.Errorf("validPrefix(%q) accepted a prefix that holds a -", p)
		}
	}
}

// An opener's error can wrap ErrUnsupported or another answer, as the remote
// adapter's errors do for a provider that cannot serve as a store. Through
// Select it is still a store that failed: read as ErrUnsupported, a caller
// went on as a host with no store, and logout deleted what the store keeps.
func TestASettingErrorNeverReadsAsAnAnswer(t *testing.T) {
	full := map[string]string{EnvStore: StoreGCP, EnvProject: "my-project", EnvPrefix: "brig"}
	for _, a := range answers {
		t.Run(a.Error(), func(t *testing.T) {
			withRemote(t, func(Remote) (Store, error) {
				return nil, fmt.Errorf("%w: the provider cannot serve", a)
			})
			_, err := Select(Config{Segment: SegmentHost}, env(full), noSystem(t))
			if err == nil {
				t.Fatal("Select succeeded")
			}
			for _, b := range answers {
				if errors.Is(err, b) {
					t.Errorf("%v matches %v, which callers read as the store's answer", err, b)
				}
			}
			var se *SettingError
			if !errors.As(err, &se) {
				t.Errorf("%v is not a SettingError", err)
			}
			if !strings.Contains(err.Error(), "the provider cannot serve") {
				t.Errorf("%q does not say what failed", err)
			}
		})
	}
}

// What a SettingError wraps and is not an answer still unwraps, so a caller
// can tell a deadline.
func TestASettingErrorStillUnwrapsAFailure(t *testing.T) {
	withRemote(t, func(Remote) (Store, error) {
		return nil, fmt.Errorf("asking the metadata server: %w", context.DeadlineExceeded)
	})
	_, err := Select(Config{Segment: SegmentHost},
		env(map[string]string{EnvStore: StoreGCP, EnvProject: "my-project", EnvPrefix: "brig"}), noSystem(t))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v does not match context.DeadlineExceeded", err)
	}
}
