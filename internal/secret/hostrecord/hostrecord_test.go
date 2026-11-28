package hostrecord

import (
	"errors"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// fake is an in-memory keyring.Store that records the configuration it was
// opened with.
type fake struct {
	keyring.Store
	cfg   keyring.Config
	items map[string][]byte
}

func (f *fake) Kind() string { return "fake" }

func (f *fake) Create(name string, v []byte) error {
	if _, ok := f.items[name]; ok {
		return keyring.ErrExists
	}
	f.items[name] = append([]byte(nil), v...)
	return nil
}

func (f *fake) Read(name string) ([]byte, error) {
	v, ok := f.items[name]
	if !ok {
		return nil, keyring.ErrNotFound
	}
	return v, nil
}

func (f *fake) Update(name string, v []byte) error {
	if _, ok := f.items[name]; !ok {
		return keyring.ErrNotFound
	}
	f.items[name] = append([]byte(nil), v...)
	return nil
}

func (f *fake) Delete(name string) error {
	if _, ok := f.items[name]; !ok {
		return keyring.ErrNotFound
	}
	delete(f.items, name)
	return nil
}

func open(t *testing.T) (Store, *fake) {
	t.Helper()
	f := &fake{items: map[string][]byte{}}
	old := openKeyring
	openKeyring = func(c keyring.Config) (keyring.Store, error) {
		f.cfg = c
		return f, nil
	}
	t.Cleanup(func() { openKeyring = old })
	s, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	return s, f
}

func TestSaveLoadReplaceDelete(t *testing.T) {
	s, f := open(t)
	if f.cfg.Service != "sh.brig.hostlease" || f.cfg.Service == "sh.brig.login" {
		t.Errorf("service = %q", f.cfg.Service)
	}
	const u = "https://one.example"
	if _, err := s.Load(u); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load before Save = %v, want ErrNotFound", err)
	}
	for _, v := range []string{"first", "second"} {
		if err := s.Save(u, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Load(u); err != nil || string(got) != "second" {
		t.Errorf("Load = %q, %v; want the second value", got, err)
	}
	if err := s.Delete(u); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(u); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Delete = %v, want ErrNotFound", err)
	}
}

func TestDeploymentsAreSeparate(t *testing.T) {
	s, _ := open(t)
	u1, u2 := "https://one.example", "https://two.example"
	for _, u := range []string{u1, u2} {
		if err := s.Save(u, []byte("v-"+u)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Delete(u2); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(u1); err != nil || string(got) != "v-"+u1 {
		t.Errorf("Load(u1) = %q, %v; want it kept", got, err)
	}
}

func TestAccountIsAValidNameAndHoldsNoURL(t *testing.T) {
	for _, u := range []string{"https://my.nofire.ai", "https://" + strings.Repeat("a", 292)} {
		a := Account(u)
		if err := secret.ValidName(a); err != nil {
			t.Errorf("Account(%.30q...) = %q: %v", u, a, err)
		}
		if strings.Contains(a, "nofire") || len(a) != 65 {
			t.Errorf("Account(%.30q...) = %q", u, a)
		}
	}
	if Account("https://a.example") == Account("https://b.example") {
		t.Error("two deployments share an account")
	}
	// Not the login store's account for the same URL.
	if strings.HasPrefix(Account("x"), "r") {
		t.Error("account looks like a login account")
	}
}
