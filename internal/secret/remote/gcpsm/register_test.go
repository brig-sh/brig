package gcpsm

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// useFake makes the registered opener build its driver against f, for one
// test.
func useFake(t *testing.T, f *fake) {
	t.Helper()
	old := newDriver
	newDriver = func(project string) (*Driver, error) {
		d, err := New(project)
		if err != nil {
			return nil, err
		}
		d.metadataBase = f.meta.URL + "/computeMetadata/v1"
		d.apiBase = f.api.URL + "/v1"
		return d, nil
	}
	t.Cleanup(func() { newDriver = old })
}

// settings is a getenv that selects this store for project, under the
// prefix brig.
func settings(project string) func(string) string {
	vars := map[string]string{keyring.EnvStore: keyring.StoreGCP, keyring.EnvProject: project, keyring.EnvPrefix: "brig"}
	return func(k string) string { return vars[k] }
}

// noKeyring is a system keyring that fails the test if it is opened.
func noKeyring(t *testing.T) func(keyring.Config) (keyring.Store, error) {
	return func(c keyring.Config) (keyring.Store, error) {
		t.Helper()
		t.Errorf("the system keyring was opened for %s", c.Service)
		return nil, errors.New("the system keyring was opened")
	}
}

// The registration is what Select finds under gcp-secret-manager.
func TestTheDriverRegistersForItsSetting(t *testing.T) {
	f := newFake(t)
	useFake(t, f)
	s, err := keyring.Select(keyring.Config{Service: "svc", Segment: keyring.SegmentSecrets}, settings(f.project), noKeyring(t))
	if err != nil {
		t.Fatal(err)
	}
	if s.Kind() != "gcp-secret-manager (project "+f.project+")" {
		t.Fatalf("Kind %q", s.Kind())
	}
	// Opening asked for the machine's identity once, and the first call
	// uses the token it got.
	if f.tokens != 1 {
		t.Fatalf("%d tokens fetched by the open", f.tokens)
	}
	if _, err := s.List(); err != nil || f.tokens != 1 {
		t.Fatalf("List after the open: %v, %d tokens", err, f.tokens)
	}
}

// With the setting present and the provider unreachable, opening fails with
// one line that names the setting, and the keyring is never opened.
func TestAnUnreachableProviderIsAnErrorAndNoFallback(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	old := newDriver
	newDriver = func(project string) (*Driver, error) {
		d, err := New(project)
		if err == nil {
			d.metadataBase, d.apiBase = url, url
		}
		return d, err
	}
	t.Cleanup(func() { newDriver = old })

	s, err := keyring.Select(keyring.Config{Service: "svc", Segment: keyring.SegmentSecrets}, settings("my-project"), noKeyring(t))
	if err == nil {
		t.Fatalf("Select succeeded with an unreachable provider: %v", s)
	}
	msg := err.Error()
	for _, want := range []string{keyring.EnvStore, keyring.StoreGCP, keyring.EnvProject, "my-project", "metadata server"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the error %q does not say %q", msg, want)
		}
	}
	if strings.Contains(msg, "\n") {
		t.Errorf("the error is more than one line: %q", msg)
	}
	if errors.Is(err, keyring.ErrUnsupported) {
		t.Errorf("%v reads as a host with no store", err)
	}
}

// A project the API refuses opens (the identity answered), and the first
// call fails with the 403 message; the keyring is not opened then either.
func TestARefusingAPIIsAnErrorAndNoFallback(t *testing.T) {
	f := newFake(t)
	f.forbid = true
	useFake(t, f)
	s, err := keyring.Select(keyring.Config{Service: "svc", Segment: keyring.SegmentSecrets}, settings(f.project), noKeyring(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.List()
	var pe *PermissionError
	if err == nil || !strings.Contains(err.Error(), "roles/secretmanager.admin") || errors.As(err, &pe) {
		// The adapter rebuilds the driver's error rather than wrapping it,
		// so the message is what carries the role.
		t.Fatalf("List under a refusing API: %v", err)
	}
}

// A project id outside the grammar is refused at the open, before any
// request, naming the setting.
func TestABadProjectIsRefusedAtTheOpen(t *testing.T) {
	f := newFake(t)
	useFake(t, f)
	_, err := keyring.Select(keyring.Config{Service: "svc", Segment: keyring.SegmentSecrets}, settings("Not_A_Project"), noKeyring(t))
	if err == nil || !strings.Contains(err.Error(), keyring.EnvProject) || !strings.Contains(err.Error(), "project id") {
		t.Fatalf("a bad project: %v", err)
	}
	if f.tokens != 0 {
		t.Fatalf("the metadata server was asked %d times", f.tokens)
	}
}

// The same name under two services is two secrets in the project: the
// login store and brig secret never read or list each other's.
func TestTheSameNameUnderTwoServicesIsTwoIDs(t *testing.T) {
	f := newFake(t)
	useFake(t, f)
	open := func(seg string) keyring.Store {
		s, err := keyring.Select(keyring.Config{Service: "svc-" + seg, Segment: seg}, settings(f.project), noKeyring(t))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	secrets, logins := open(keyring.SegmentSecrets), open(keyring.SegmentLogin)
	if err := secrets.Create("gh-token", []byte("value-of-the-secret")); err != nil {
		t.Fatal(err)
	}
	if err := logins.Create("gh-token", []byte("value-of-the-login")); err != nil {
		t.Fatal(err)
	}
	if got, want := f.ids(), []string{"brig-l-gh--token", "brig-s-gh--token"}; !slices.Equal(got, want) {
		t.Fatalf("ids %v, want %v", got, want)
	}
	for s, want := range map[keyring.Store]string{secrets: "value-of-the-secret", logins: "value-of-the-login"} {
		v, err := s.Read("gh-token")
		if err != nil || string(v) != want {
			t.Errorf("Read: %q, %v; want %q", v, err, want)
		}
	}
	if err := logins.Delete("gh-token"); err != nil {
		t.Fatal(err)
	}
	list, err := secrets.List()
	if err != nil || len(list) != 1 || list[0].Name != "gh-token" {
		t.Fatalf("brig secret's list after the login was deleted: %+v, %v", list, err)
	}
}
