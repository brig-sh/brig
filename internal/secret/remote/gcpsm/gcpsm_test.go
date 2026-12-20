package gcpsm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/secret/remote"
	"github.com/brig-sh/brig/internal/secret/remote/remotetest"
)

func TestTheDriverPassesTheConformanceSuite(t *testing.T) {
	remotetest.RunDriverConformance(t, func(t *testing.T) remote.Driver {
		f := newFake(t)
		return damager{f.driver(t), f}
	})
}

// damager is the driver with the fake's way to leave a secret with no
// version, so the conformance suite checks a damaged id against this driver.
type damager struct {
	*Driver
	f *fake
}

func (d damager) Damage(_ context.Context, id string) error {
	d.f.put(id, nil, nil)
	d.f.age(id, d.now().Add(-time.Hour))
	return nil
}

// Secret Manager compares ids with case, as the fake does, so the suite's
// sweep under its lower-case prefix does not see an id planted in upper
// case. Run against one shared project, the suite leaves nothing behind.
func TestTheConformanceSuiteLeavesNothingBehind(t *testing.T) {
	f := newFake(t)
	t.Run("suite", func(t *testing.T) {
		remotetest.RunDriverConformance(t, func(t *testing.T) remote.Driver { return damager{f.driver(t), f} })
	})
	if ids := f.ids(); len(ids) != 0 {
		t.Fatalf("the suite left %v in the project", ids)
	}
}

// store returns the adapter over d under prefix.
func store(t *testing.T, d remote.Driver, prefix string) *remote.Store {
	t.Helper()
	s, err := remote.New(d, prefix)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// clock is a now that a test moves.
type clock struct{ t atomic.Int64 }

func newClock() *clock {
	c := &clock{}
	c.t.Store(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *clock) now() time.Time          { return time.Unix(0, c.t.Load()) }
func (c *clock) advance(d time.Duration) { c.t.Add(int64(d)) }

func TestNewRefusesAProjectIDOutsideTheGrammar(t *testing.T) {
	for _, p := range []string{"", "short", "My-Project", "my_project", "my-project-", "1my-project",
		"example.com:my-project", "my-project/../x", "my project", strings.Repeat("a", 31)} {
		if _, err := New(p); err == nil {
			t.Errorf("New(%q) succeeded", p)
		}
	}
	for _, p := range []string{"my-project", "abcdef", "a-1-2-3-4", strings.Repeat("a", 30)} {
		if _, err := New(p); err != nil {
			t.Errorf("New(%q): %v", p, err)
		}
	}
}

// The endpoints are the documented constants unless a test changes them.
func TestTheEndpointsAreFixed(t *testing.T) {
	d, err := New("my-project")
	if err != nil {
		t.Fatal(err)
	}
	if d.metadataBase != "http://metadata.google.internal/computeMetadata/v1" ||
		d.apiBase != "https://secretmanager.googleapis.com/v1" {
		t.Fatalf("endpoints %s and %s", d.metadataBase, d.apiBase)
	}
	if d.Kind() != "gcp-secret-manager (project my-project)" {
		t.Fatalf("Kind %q", d.Kind())
	}
}

// No request goes through a proxy from the environment: the API gets the
// machine's token and every value, and the metadata server chooses the
// identity. A test with HTTPS_PROXY set would prove nothing, since the
// fake's loopback address is never proxied, so the transport is checked.
func TestTheDriverUsesNoProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")
	d, err := New("my-project")
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := d.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the transport is %T", d.client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("the transport takes a proxy")
	}
}

// An answer without Metadata-Flavor: Google did not come from the metadata
// server. Its token is not used, and the API is never called with it.
func TestTheMetadataAnswerMustCarryTheFlavorHeader(t *testing.T) {
	f := newFake(t)
	f.noFlavor = true
	d := f.driver(t)
	_, err := d.Token(context.Background())
	var ie *IdentityError
	if !errors.As(err, &ie) || !strings.Contains(err.Error(), "Metadata-Flavor: Google") {
		t.Fatalf("a token answered without the header: %v", err)
	}
	if _, _, err := d.Get(context.Background(), "brig-s-x"); err == nil {
		t.Fatal("Get succeeded with a token from an answer without the header")
	}
	if n := f.callsMatching("/v1/"); n != 0 {
		t.Fatalf("the API was called %d times", n)
	}
	if f.token != "" && strings.Contains(err.Error(), f.token) {
		t.Fatalf("the error carries the token: %v", err)
	}
}

// The request carries the header the metadata server demands.
func TestTheMetadataRequestCarriesTheFlavorHeader(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Metadata-Flavor")
		w.Header().Set("Metadata-Flavor", "Google")
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}`))
	}))
	defer srv.Close()
	d, _ := New("my-project")
	d.metadataBase = srv.URL
	if _, err := d.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got != "Google" {
		t.Fatalf("Metadata-Flavor %q", got)
	}
}

// A metadata server that answers but gives no usable token is refused, and
// the error quotes nothing of its answer.
func TestAnUnusableTokenAnswerIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"not json":     `ya29.token-in-plain-text`,
		"no token":     `{"expires_in":3600,"token_type":"Bearer"}`,
		"not bearer":   `{"access_token":"ya29.secret-token","expires_in":3600,"token_type":"MAC"}`,
		"no lifetime":  `{"access_token":"ya29.secret-token","token_type":"Bearer"}`,
		"header break": `{"access_token":"ya29.secret\r\nX-Evil: 1","expires_in":3600,"token_type":"Bearer"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Metadata-Flavor", "Google")
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			d, _ := New("my-project")
			d.metadataBase = srv.URL
			_, err := d.Token(context.Background())
			if err == nil {
				t.Fatal("the token was accepted")
			}
			if strings.Contains(err.Error(), "ya29") || strings.Contains(err.Error(), "Evil") {
				t.Fatalf("the error quotes the answer: %v", err)
			}
		})
	}
}

func TestAnUnreachableMetadataServerIsAnIdentityError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	d, _ := New("my-project")
	d.metadataBase = url
	_, err := d.Token(context.Background())
	var ie *IdentityError
	if !errors.As(err, &ie) {
		t.Fatalf("%v is not an IdentityError", err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Fatalf("the error is more than one line: %q", err)
	}
}

// One token serves every call until a minute before it expires, then the
// next call fetches another.
func TestTheTokenIsCachedUntilShortlyBeforeItExpires(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	c := newClock()
	d.now = c.now
	ctx := context.Background()
	for range 5 {
		if _, err := d.List(ctx, "brig-s-"); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokens != 1 {
		t.Fatalf("%d tokens fetched for five calls", f.tokens)
	}
	c.advance(time.Hour - refreshMargin - time.Second)
	if _, err := d.List(ctx, "brig-s-"); err != nil || f.tokens != 1 {
		t.Fatalf("just inside the margin: %d tokens, %v", f.tokens, err)
	}
	c.advance(2 * time.Second)
	if _, err := d.List(ctx, "brig-s-"); err != nil || f.tokens != 2 {
		t.Fatalf("past the margin: %d tokens, %v", f.tokens, err)
	}
}

// A token that lives no longer than the margin is used once and not kept.
func TestAShortLivedTokenIsNotKept(t *testing.T) {
	f := newFake(t)
	f.tokenTTL = 30
	d := f.driver(t)
	for range 3 {
		if _, err := d.List(context.Background(), "brig-s-"); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokens != 3 {
		t.Fatalf("%d tokens fetched for three calls with a 30-second token", f.tokens)
	}
}

// A token the API refuses before it expires is dropped, so the next call
// fetches a fresh one rather than sending the refused one for an hour.
func TestARefusedTokenIsDropped(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	ctx := context.Background()
	if _, err := d.List(ctx, "brig-s-"); err != nil {
		t.Fatal(err)
	}
	f.revoke()
	_, err := d.List(ctx, "brig-s-")
	var pe *PermissionError
	if !errors.As(err, &pe) {
		t.Fatalf("a refused token: %v, want a PermissionError", err)
	}
	if _, err := d.List(ctx, "brig-s-"); err != nil {
		t.Fatalf("the call after a refused token: %v", err)
	}
	if f.tokens != 2 {
		t.Fatalf("%d tokens fetched, want 2", f.tokens)
	}
}

// A 403 is one error that names the project and the role, and not the token.
func TestA403NamesTheProjectAndTheRole(t *testing.T) {
	f := newFake(t)
	f.forbid = true
	d := f.driver(t)
	s := store(t, d, "brig-s-")
	for name, err := range map[string]error{
		"driver": func() error { _, err := d.List(context.Background(), "brig-s-"); return err }(),
		"store":  func() error { _, err := s.List(); return err }(),
		"create": s.Create("gh-token", []byte("value-403")),
	} {
		if err == nil {
			t.Fatalf("%s: succeeded under a 403", name)
		}
		for _, want := range append([]string{f.project, "403", "PERMISSION_DENIED"}, permissions...) {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the error %q does not say %q", name, err, want)
			}
		}
		// A role that can change IAM is not one to recommend: whoever acts as
		// the VM's service account could grant anyone every secret.
		if strings.Contains(err.Error(), "roles/secretmanager.admin") || strings.Contains(err.Error(), "roles/secretmanager.editor") {
			t.Errorf("%s: the error %q recommends a predefined role", name, err)
		}
		if strings.Contains(err.Error(), f.token) {
			t.Errorf("%s: the error carries the token: %v", name, err)
		}
		if errors.Is(err, remote.ErrNotFound) || errors.Is(err, remote.ErrUnsupported) {
			t.Errorf("%s: a 403 reads as %v", name, err)
		}
	}
}

// List follows nextPageToken to the end.
func TestListFollowsEveryPage(t *testing.T) {
	f := newFake(t)
	f.pageSize = 2
	var want []string
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		f.put("brig-s-"+n, nil, []byte("v"))
		want = append(want, "brig-s-"+n)
	}
	entries, err := f.driver(t).List(context.Background(), "brig-s-")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.ID)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("List: %v, want %v", got, want)
	}
	if n := f.callsMatching("GET /v1/projects/" + f.project + "/secrets"); n != 3 {
		t.Fatalf("%d list requests for three pages", n)
	}
}

// A server that returns a page token it returned before would page forever.
func TestListStopsOnARepeatedPageToken(t *testing.T) {
	f := newFake(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"secrets":[{"name":"projects/1/secrets/brig-s-a"}],"nextPageToken":"same"}`))
	}))
	defer srv.Close()
	d := f.driver(t)
	d.apiBase = srv.URL + "/v1"
	if _, err := d.List(context.Background(), "brig-s-"); err == nil {
		t.Fatal("List of an endless listing succeeded")
	}
}

// The filter is a substring match without regard to case, so the driver
// drops what does not begin with the prefix, and the adapter drops what
// begins with it and is not a name brig wrote.
func TestListSkipsForeignSecrets(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	s := store(t, d, "brig-s-")
	if err := s.Create("gh-token", []byte("value-mine")); err != nil {
		t.Fatal(err)
	}
	f.put("other-brig-s-token", nil, []byte("v")) // holds the prefix, not at the start
	f.put("BRIG-S-token", nil, []byte("v"))       // the prefix in another case
	f.put("brig-s-a_b", nil, []byte("v"))         // under the prefix, not the codec's
	f.put("brig-l-token", nil, []byte("v"))       // another service's
	entries, err := d.List(context.Background(), "brig-s-")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range entries {
		ids = append(ids, e.ID)
	}
	slices.Sort(ids)
	if want := []string{"brig-s-a_b", "brig-s-gh--token"}; !slices.Equal(ids, want) {
		t.Fatalf("driver List: %v, want %v", ids, want)
	}
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "gh-token" {
		t.Fatalf("store List: %+v, want gh-token alone", list)
	}
}

// Every Put writes brig-modified, and List reports it as the modification
// time; a secret brig did not write has none.
func TestListReportsTheTimeOfBrigsLastWrite(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	c := newClock()
	d.now = c.now
	s := store(t, d, "brig-s-")
	if err := s.Create("gh-token", []byte("one")); err != nil {
		t.Fatal(err)
	}
	created := c.now()
	c.advance(time.Hour)
	if err := s.Update("gh-token", []byte("two")); err != nil {
		t.Fatal(err)
	}
	f.put("brig-s-byhand", nil, []byte("v"))
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]time.Time{}
	for _, e := range list {
		got[e.Name] = e.Modified
	}
	if !got["gh-token"].Equal(created.Add(time.Hour)) {
		t.Errorf("gh-token modified %v, want %v", got["gh-token"], created.Add(time.Hour))
	}
	if m, ok := got["byhand"]; !ok || !m.IsZero() {
		t.Errorf("a secret brig did not write: %v, %v; want listed with no time", m, ok)
	}
}

// An update replaces brig's annotations and keeps another program's.
func TestAnUpdateKeepsAnnotationsThatAreNotBrigs(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	ctx := context.Background()
	f.put("brig-s-x", map[string]string{"owner": "ops", annFrom: "file:old"}, []byte("v"))
	if err := d.Put(ctx, "brig-s-x", []byte("w"), remote.Meta{ExpiresAt: "1767225600000"}, remote.UpdateOnly); err != nil {
		t.Fatal(err)
	}
	a := f.secrets["brig-s-x"].annotations
	if a["owner"] != "ops" || a[annFrom] != "" || a[annExpires] != "1767225600000" || a[annModified] == "" {
		t.Fatalf("annotations after an update: %v", a)
	}
}

// A secret whose latest version is disabled has no value, and reads as
// absent, as does one that is not there.
func TestASecretWhoseLatestVersionIsDisabledIsNotFound(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	f.put("brig-s-off", nil, []byte("v"))
	f.secrets["brig-s-off"].disabled = true
	for _, id := range []string{"brig-s-off", "brig-s-missing"} {
		if _, _, err := d.Get(context.Background(), id); !errors.Is(err, remote.ErrNotFound) {
			t.Errorf("Get %s: %v, want ErrNotFound", id, err)
		}
	}
}

// A secret with no version is half a create, and the API answers its access
// with the 404 of a secret that is not there. The driver gets the secret to
// tell them apart, and reports it damaged: a create of it still finds it
// there, an update writes its value, and a delete removes it.
func TestASecretWithNoVersionIsDamaged(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	s := store(t, d, "brig-s-")
	ctx := context.Background()
	f.put("brig-s-empty", nil, nil)
	f.put("brig-s-gone", nil, nil)
	// Made long enough ago that it is no create still under way.
	f.age("brig-s-empty", d.now().Add(-time.Hour))
	f.age("brig-s-gone", d.now().Add(-time.Hour))
	if _, _, err := d.Get(ctx, "brig-s-empty"); !errors.Is(err, remote.ErrDamaged) || errors.Is(err, remote.ErrNotFound) {
		t.Fatalf("Get of a secret with no version: %v, want ErrDamaged", err)
	}
	if err := s.Create("empty", []byte("value-create")); !errors.Is(err, remote.ErrExists) {
		t.Fatalf("Create of a damaged secret: %v, want ErrExists: it is not adopted", err)
	}
	if err := s.Update("empty", []byte("value-healed")); err != nil {
		t.Fatalf("Update of a damaged secret: %v, want it healed", err)
	}
	readIs(t, s, "empty", "value-healed")
	if err := s.Delete("gone"); err != nil {
		t.Fatalf("Delete of a damaged secret: %v", err)
	}
	if _, err := s.Read("gone"); !errors.Is(err, remote.ErrNotFound) {
		t.Fatalf("Read after the delete: %v, want ErrNotFound", err)
	}
}

// A secret with no version that was made less than two minutes ago is
// another process's create between its two requests, and reads as not found,
// so renewal does not clear a journal still being created. One two minutes
// old or older is damaged, and so is one whose createTime is missing or does
// not parse. The age is measured on the service's clock, the Date of its answer,
// however wrong the host's clock is, and on the host's when there is no Date.
func TestAYoungSecretWithNoVersionIsNotFound(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	c := newClock()
	d.now = c.now
	at := func(off time.Duration) *string {
		v := c.now().Add(off).Format(time.RFC3339Nano)
		return &v
	}
	text := func(v string) *string { return &v }
	for name, tc := range map[string]struct {
		createTime *string
		want       error
	}{
		"made a moment ago":         {at(-time.Second), remote.ErrNotFound},
		"made just under 2m ago":    {at(-creating + time.Second), remote.ErrNotFound},
		"made ahead of the Date":    {at(clockLead), remote.ErrNotFound},
		"made too far ahead of it":  {at(clockLead + time.Second), remote.ErrDamaged},
		"made 2m ago":               {at(-creating), remote.ErrDamaged},
		"made an hour ago":          {at(-time.Hour), remote.ErrDamaged},
		"with no createTime":        {text(""), remote.ErrDamaged},
		"with a createTime of junk": {text("yesterday"), remote.ErrDamaged},
	} {
		t.Run(name, func(t *testing.T) {
			f.put("brig-s-half", nil, nil)
			for _, clock := range []struct {
				host time.Duration
				date string
			}{
				{0, c.now().UTC().Format(http.TimeFormat)},
				{-time.Hour, c.now().UTC().Format(http.TimeFormat)},
				{time.Hour, c.now().UTC().Format(http.TimeFormat)},
				{0, ""},
				{0, "junk"},
			} {
				d.now = func() time.Time { return c.now().Add(clock.host) }
				f.lockedSet(func() {
					f.secrets["brig-s-half"].createTime = tc.createTime
					f.date = &clock.date
				})
				_, _, err := d.Get(context.Background(), "brig-s-half")
				if !errors.Is(err, tc.want) {
					t.Fatalf("with the host's clock %v off and Date %q, Get = %v, want %v", clock.host, clock.date, err, tc.want)
				}
			}
			d.now = c.now
			if err := d.Put(context.Background(), "brig-s-half", []byte("v"), remote.Meta{}, remote.CreateOnly); !errors.Is(err, remote.ErrExists) {
				t.Fatalf("a create of it: %v, want ErrExists: it is there", err)
			}
		})
	}
}

// A create whose first version fails, and whose delete of the empty secret
// fails too, returns an error that says both, and leaves a secret with no
// version. That secret reads as damaged, not as absent, and the next update
// heals it.
func TestAFailedCleanupDeleteLeavesADamagedSecretThatAnUpdateHeals(t *testing.T) {
	f := newFake(t)
	f.failVersion, f.failDelete = http.StatusInternalServerError, http.StatusInternalServerError
	d := f.driver(t)
	s := store(t, d, "brig-s-")
	err := s.Create("gh-token", []byte("value-half"))
	if err == nil || !strings.Contains(err.Error(), "deleting the empty secret") {
		t.Fatalf("a create whose version and delete failed: %v", err)
	}
	f.lockedSet(func() { f.failVersion, f.failDelete = 0, 0 })
	// The create stopped long enough ago that it is not still under way.
	f.age("brig-s-gh--token", d.now().Add(-time.Hour))
	if _, err := s.Read("gh-token"); !errors.Is(err, remote.ErrDamaged) {
		t.Fatalf("Read of what the create left: %v, want ErrDamaged", err)
	}
	if err := s.Create("gh-token", []byte("value-again")); !errors.Is(err, remote.ErrExists) {
		t.Fatalf("Create over what the create left: %v, want ErrExists", err)
	}
	if err := s.Update("gh-token", []byte("value-whole")); err != nil {
		t.Fatal(err)
	}
	readIs(t, s, "gh-token", "value-whole")
}

// A create whose first version fails deletes the empty secret it made, so
// the name is free for the next create and nothing is left behind.
func TestAFailedFirstVersionLeavesNothingBehind(t *testing.T) {
	f := newFake(t)
	f.failVersion = http.StatusInternalServerError
	d := f.driver(t)
	s := store(t, d, "brig-s-")
	err := s.Create("gh-token", []byte("value-half"))
	if err == nil {
		t.Fatal("a create whose version failed succeeded")
	}
	if ids := f.ids(); len(ids) != 0 {
		t.Fatalf("a failed create left %v", ids)
	}
	if n := f.callsMatching("DELETE"); n != 1 {
		t.Fatalf("%d deletes after the failed version", n)
	}
	f.lockedSet(func() { f.failVersion = 0 })
	if err := s.Create("gh-token", []byte("value-whole")); err != nil {
		t.Fatalf("the create after a failed one: %v", err)
	}
}

// The clean-up runs even when the caller's context ended while the version
// was being added.
func TestTheCleanUpOutlivesTheCallersContext(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The version request cancels the caller's context and then fails.
	inner := f.api.Config.Handler
	f.api.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":addVersion") {
			cancel()
			f.fail(w, http.StatusServiceUnavailable, "UNAVAILABLE", "try again")
			return
		}
		inner.ServeHTTP(w, r)
	})
	err := d.Put(ctx, "brig-s-x", []byte("v"), remote.Meta{}, remote.CreateOnly)
	if err == nil {
		t.Fatal("the create succeeded")
	}
	if ids := f.ids(); len(ids) != 0 {
		t.Fatalf("a create cancelled mid-way left %v", ids)
	}
}

// No redirect is followed, from the API or the metadata server, so neither
// the token nor a value reaches the host a redirect names.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var reached atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.Header().Set("Metadata-Flavor", "Google")
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}`))
	}))
	defer elsewhere.Close()

	f := newFake(t)
	d := f.driver(t)
	if _, err := d.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.lockedSet(func() { f.redirectTo = elsewhere.URL + "/steal" })
	err := store(t, d, "brig-s-").Create("gh-token", []byte("value-redirected"))
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("a redirected create: %v", err)
	}

	meta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		http.Redirect(w, r, elsewhere.URL+"/token", http.StatusFound)
	}))
	defer meta.Close()
	d2, _ := New("my-project")
	d2.metadataBase = meta.URL
	if _, err := d2.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("a redirected token request: %v", err)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the redirect target was reached %d times", n)
	}
}

// valueForms are the spellings of v an error must not hold.
func valueForms(v []byte) []string {
	return []string{string(v), base64.StdEncoding.EncodeToString(v), base64.RawStdEncoding.EncodeToString(v),
		base64.URLEncoding.EncodeToString(v), hex.EncodeToString(v)}
}

// A server that quotes the request, its body and its Authorization header,
// in every error gets none of them into an error of the driver's or the
// store's: not the value, and not the token.
func TestNoValueOrTokenInAnyError(t *testing.T) {
	f := newFake(t)
	f.echo = true
	d := f.driver(t)
	s := store(t, d, "brig-s-")
	ctx := context.Background()
	value := []byte("value-that-must-never-be-quoted-0123456789")
	if err := s.Create("taken", []byte("other")); err != nil {
		t.Fatal(err)
	}
	var errs []error
	collect := func(err error) {
		if err == nil {
			t.Error("a call that should fail succeeded")
			return
		}
		errs = append(errs, err)
	}
	collect(d.Put(ctx, "brig-s-taken", value, remote.Meta{}, remote.CreateOnly)) // 409, body quoted
	collect(s.Create("taken", value))
	collect(d.Put(ctx, "brig-s-missing", value, remote.Meta{}, remote.UpdateOnly)) // 404
	_, _, err := d.Get(ctx, "brig-s-missing")
	collect(err)
	collect(d.Delete(ctx, "brig-s-missing"))
	f.lockedSet(func() { f.failVersion = http.StatusBadRequest })
	collect(d.Put(ctx, "brig-s-new", value, remote.Meta{}, remote.CreateOnly)) // the version fails
	collect(s.Create("new", value))
	collect(s.Update("taken", value))
	f.lockedSet(func() { f.failVersion = 0; f.forbid = true })
	collect(d.Put(ctx, "brig-s-new", value, remote.Meta{}, remote.CreateOnly))
	_, err = d.List(ctx, "brig-s-")
	collect(err)
	f.lockedSet(func() { f.forbid = false })
	f.revoke()
	collect(d.Put(ctx, "brig-s-new", value, remote.Meta{}, remote.CreateOnly)) // 401, echoes the old token

	f.mu.Lock()
	tokens := []string{}
	for i := 1; i <= f.tokens; i++ {
		tokens = append(tokens, "ya29.fake-token-"+string(rune('0'+i))+"-of-the-machine")
	}
	f.mu.Unlock()
	for _, err := range errs {
		msg := err.Error()
		for _, form := range valueForms(value) {
			if strings.Contains(msg, form) {
				t.Errorf("the error carries the value: %q", msg)
			}
		}
		for _, tok := range tokens {
			if strings.Contains(msg, tok) || strings.Contains(msg, "fake-token") {
				t.Errorf("the error carries a token: %q", msg)
			}
		}
	}
	// The echo did reach the driver: a message from a call that carried no
	// value and no token is kept, so the test is not passing on silence.
	f.lockedSet(func() { f.echo = false })
	_, _, err = d.Get(ctx, "brig-s-missing")
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("a plain 404 lost its message: %v", err)
	}
}

// A response is read through a limit.
func TestAnOversizedAnswerIsRefused(t *testing.T) {
	f := newFake(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"secrets":[`))
		chunk := bytes.Repeat([]byte(`{"name":"projects/1/secrets/brig-s-a"},`), 1<<14)
		for range 10 {
			_, _ = w.Write(chunk)
		}
		_, _ = w.Write([]byte(`{}]}`))
	}))
	defer srv.Close()
	d := f.driver(t)
	d.apiBase = srv.URL + "/v1"
	if _, err := d.List(context.Background(), "brig-s-"); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("an answer over the limit: %v", err)
	}
}

// A checksum that does not match the payload is refused rather than
// returned as the value.
func TestAPayloadThatFailsItsChecksumIsRefused(t *testing.T) {
	f := newFake(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":access") {
			_, _ = w.Write([]byte(`{"payload":{"data":"dmFsdWU=","dataCrc32c":"1"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"name":"projects/1/secrets/brig-s-a"}`))
	}))
	defer srv.Close()
	d := f.driver(t)
	d.apiBase = srv.URL + "/v1"
	if _, _, err := d.Get(context.Background(), "brig-s-a"); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("a payload with a wrong checksum: %v", err)
	}
}

// Renewal takes a create-only write as its lock across processes, so a
// create must be one conditional request. Many creates of one id at once
// leave exactly one winner, every other gets ErrExists, the winner's value
// is the one stored, and no create reads the secret before it writes.
func TestConcurrentCreatesOfOneIDHaveOneWinner(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	if _, err := d.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	const n = 8
	// Every create request waits until all n have arrived, so they are at
	// the server together and none is answered before another is sent.
	var arrived sync.WaitGroup
	arrived.Add(n)
	inner := f.api.Config.Handler
	f.api.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/secrets") {
			arrived.Done()
			arrived.Wait()
		}
		inner.ServeHTTP(w, r)
	})
	errs := make([]error, n)
	var done sync.WaitGroup
	for i := range n {
		done.Add(1)
		go func() {
			defer done.Done()
			errs[i] = d.Put(context.Background(), "brig-s-lock", []byte("value-"+strconv.Itoa(i)), remote.Meta{}, remote.CreateOnly)
		}()
	}
	done.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner >= 0:
			t.Fatalf("creates %d and %d both succeeded", winner, i)
		case err == nil:
			winner = i
		case !errors.Is(err, remote.ErrExists):
			t.Errorf("create %d: %v, want ErrExists", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no create succeeded")
	}
	v, _, err := d.Get(context.Background(), "brig-s-lock")
	if err != nil || string(v) != "value-"+strconv.Itoa(winner) {
		t.Fatalf("the stored value is %q, %v; want the winner's", v, err)
	}
	if got := f.callsMatching("GET /v1/projects/" + f.project + "/secrets/brig-s-lock"); got != 2 {
		// The Get above reads the secret and its latest version.
		t.Fatalf("%d reads of the secret; a create read it before writing", got-2)
	}
}

// A create leaves one version, and an update destroys every version but the
// one it added, so a renewed credential leaves no superseded token readable.
// A delete removes the secret and every version with it.
func TestAnUpdateLeavesOneEnabledVersion(t *testing.T) {
	f := newFake(t)
	s := store(t, f.driver(t), "brig-s-")
	if err := s.Create("gh-token", []byte("value-0")); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.enabledVersions("brig-s-gh--token"); !slices.Equal(got, []int{1}) {
		t.Fatalf("versions after a create: %v, want [1]", got)
	}
	for i := 1; i <= 3; i++ {
		if err := s.Update("gh-token", []byte("value-"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
		got, leaked := f.enabledVersions("brig-s-gh--token")
		if !slices.Equal(got, []int{i + 1}) || leaked {
			t.Fatalf("versions after update %d: %v, leaked %v; want [%d], each older one destroyed", i, got, leaked, i+1)
		}
	}
	readIs(t, s, "gh-token", "value-3")
	if n := f.callsMatching(":disable"); n != 0 {
		t.Fatalf("%d versions disabled; a superseded one is destroyed", n)
	}
	if err := s.Delete("gh-token"); err != nil {
		t.Fatal(err)
	}
	if ids := f.ids(); len(ids) != 0 {
		t.Fatalf("a delete left %v", ids)
	}
}

// Two updates of one secret can overlap: the broker writes a renewed
// credential back while `brig secret update` runs. Each destroys only the
// versions older than its own, so the later writer's version stays and a
// value is always readable. Were each to destroy every version but its own,
// both would be destroyed and the secret would read as not found.
func TestAnUpdateLeavesANewerVersionAlone(t *testing.T) {
	f := newFake(t)
	s := store(t, f.driver(t), "brig-s-")
	if err := s.Create("gh-token", []byte("value-0")); err != nil {
		t.Fatal(err)
	}
	// This update adds version 2. Another writer's version 3 lands before
	// this one lists.
	f.lockedSet(func() { f.raceVersion = []byte("value-of-the-other-writer") })
	if err := s.Update("gh-token", []byte("value-1")); err != nil {
		t.Fatal(err)
	}
	got, leaked := f.enabledVersions("brig-s-gh--token")
	if !slices.Equal(got, []int{2, 3}) || leaked {
		t.Fatalf("versions after an update another writer overtook: %v, leaked %v; want [2 3]: "+
			"version 1 destroyed, the newer version 3 left alone", got, leaked)
	}
	readIs(t, s, "gh-token", "value-of-the-other-writer")
	// The next update is newer than both and destroys both.
	if err := s.Update("gh-token", []byte("value-2")); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.enabledVersions("brig-s-gh--token"); !slices.Equal(got, []int{4}) {
		t.Fatalf("versions after the next update: %v, want [4]", got)
	}
}

// Adding a version does not change a secret's etag, so two updates that
// overlap read the same etag, and the second patch of the annotations is
// refused as stale. Whatever the order, the provenance a read returns is the
// one written with the value it returns: renewal reads the expiry from it.
// When the refused writer's version is the newer, it reads the secret again
// and patches once more; when the other writer's version is newer, it leaves
// that writer's provenance.
func TestOverlappingUpdatesLeaveTheProvenanceOfTheValue(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		// call is the request of this update that the other one runs
		// before.
		call string
		// want is the writer whose value and provenance remain.
		want string
	}{
		// The other writer reads, adds and patches between this one's read
		// and its add: this version is the newer, and its patch is refused.
		"the refused writer is the newer": {":addVersion", "this"},
		// The other writer reads, adds and patches between this one's add
		// and its patch: the other's version is the newer.
		"the refused writer is the older": {"PATCH", "other"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			this, other := f.driver(t), f.driver(t)
			const id = "brig-s-gh--token"
			if err := this.Put(ctx, id, []byte("value-0"), remote.Meta{From: "first"}, remote.CreateOnly); err != nil {
				t.Fatal(err)
			}
			var otherErr error
			f.lockedSet(func() {
				f.beforeCall = tc.call
				f.before = func() {
					otherErr = other.Put(ctx, id, []byte("value-other"), remote.Meta{From: "other"}, remote.UpdateOnly)
				}
			})
			if err := this.Put(ctx, id, []byte("value-this"), remote.Meta{From: "this"}, remote.UpdateOnly); err != nil {
				t.Fatal(err)
			}
			if otherErr != nil {
				t.Fatal(otherErr)
			}
			if n := f.callsMatching("PATCH"); n < 3 && tc.want == "this" {
				t.Fatalf("%d patches, want the refused one tried again", n)
			}
			v, meta, err := this.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if string(v) != "value-"+tc.want || meta.From != tc.want {
				t.Fatalf("the secret reads %q with the provenance of %q; want %q with its own", v, meta.From, "value-"+tc.want)
			}
		})
	}
}

// The newest writer's patch is tried again each time another patch lands
// before it, as older writers' retries do, and not without end.
func TestTheNewestWriterPatchesUntilItLands(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		refusals, patches int
		want              string
	}{
		{2, 3, "this"},
		{patchTries - 1, patchTries, "this"},
		{patchTries + 3, patchTries, "older"},
	} {
		t.Run(fmt.Sprintf("%d refusals", tc.refusals), func(t *testing.T) {
			f := newFake(t)
			this, older := f.driver(t), f.driver(t)
			const id = "brig-s-gh--token"
			if err := this.Put(ctx, id, []byte("value-0"), remote.Meta{From: "first"}, remote.CreateOnly); err != nil {
				t.Fatal(err)
			}
			left := tc.refusals
			var arm func()
			arm = func() {
				f.lockedSet(func() {
					f.beforeCall = "PATCH"
					f.before = func() {
						var s secret
						if err := older.do(ctx, request{method: http.MethodGet, path: secretPath(id)}, &s); err != nil {
							t.Error(err)
						}
						if err := older.patch(ctx, id, older.annotations(remote.Meta{From: "older"}), s.Etag); err != nil {
							t.Error(err)
						}
						if left--; left > 0 {
							arm()
						}
					}
				})
			}
			arm()
			if err := this.Put(ctx, id, []byte("value-this"), remote.Meta{From: "this"}, remote.UpdateOnly); err != nil {
				t.Fatal(err)
			}
			f.lockedSet(func() { f.before = nil })
			if n := f.callsMatching("PATCH") - (tc.refusals - max(left, 0)); n != tc.patches {
				t.Errorf("this update sent %d patches, want %d", n, tc.patches)
			}
			v, meta, err := this.Get(ctx, id)
			if err != nil || string(v) != "value-this" || meta.From != tc.want {
				t.Errorf("Get = %q from %q, %v; want value-this from %q", v, meta.From, err, tc.want)
			}
		})
	}
}

// A destroy that fails does not fail the update: the add is in, so the
// update returns nil, the new value reads back, the older version stays, and
// the next update destroys it. Were the update to fail, brig login would
// revoke the token it had just stored, and renewal would retry the update
// for ever without reaching its write-back.
func TestAFailedDestroyIsRetriedByTheNextUpdate(t *testing.T) {
	f := newFake(t)
	s := store(t, f.driver(t), "brig-s-")
	if err := s.Create("gh-token", []byte("value-first")); err != nil {
		t.Fatal(err)
	}
	f.lockedSet(func() { f.failDestroy = http.StatusInternalServerError })
	if err := s.Update("gh-token", []byte("value-second")); err != nil {
		t.Fatalf("an update whose destroy failed: %v, want nil: the value is stored", err)
	}
	readIs(t, s, "gh-token", "value-second")
	if got, _ := f.enabledVersions("brig-s-gh--token"); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("versions after a failed destroy: %v, want [1 2]", got)
	}

	f.lockedSet(func() { f.failDestroy = 0 })
	if err := s.Update("gh-token", []byte("value-third")); err != nil {
		t.Fatal(err)
	}
	got, leaked := f.enabledVersions("brig-s-gh--token")
	if !slices.Equal(got, []int{3}) || leaked {
		t.Fatalf("versions after the next update: %v, leaked %v; want [3]", got, leaked)
	}
	readIs(t, s, "gh-token", "value-third")
}

// An annotation patch that fails does not fail the update either: the new
// value reads back, the older version is still destroyed, and the next
// update writes the annotations.
func TestAFailedPatchIsRetriedByTheNextUpdate(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	ctx := context.Background()
	f.put("brig-s-x", map[string]string{annExpires: "1"}, []byte("value-first"))
	f.lockedSet(func() { f.failPatch = http.StatusInternalServerError })
	if err := d.Put(ctx, "brig-s-x", []byte("value-second"), remote.Meta{ExpiresAt: "2"}, remote.UpdateOnly); err != nil {
		t.Fatalf("an update whose patch failed: %v, want nil: the value is stored", err)
	}
	if v, m, err := d.Get(ctx, "brig-s-x"); err != nil || string(v) != "value-second" || m.ExpiresAt != "1" {
		t.Fatalf("Get: %q, %+v, %v; want the new value under the old annotations", v, m, err)
	}
	if got, _ := f.enabledVersions("brig-s-x"); !slices.Equal(got, []int{2}) {
		t.Fatalf("versions after a failed patch: %v, want [2]", got)
	}
	f.lockedSet(func() { f.failPatch = 0 })
	if err := d.Put(ctx, "brig-s-x", []byte("value-third"), remote.Meta{ExpiresAt: "3"}, remote.UpdateOnly); err != nil {
		t.Fatal(err)
	}
	if _, m, err := d.Get(ctx, "brig-s-x"); err != nil || m.ExpiresAt != "3" {
		t.Fatalf("Get after the next update: %+v, %v; want the annotations written", m, err)
	}
}

// A list of the versions that fails destroys nothing and does not fail the
// update; the next update lists again and destroys every older version.
func TestAFailedVersionListIsRetriedByTheNextUpdate(t *testing.T) {
	f := newFake(t)
	s := store(t, f.driver(t), "brig-s-")
	if err := s.Create("gh-token", []byte("value-first")); err != nil {
		t.Fatal(err)
	}
	f.lockedSet(func() { f.failList = http.StatusServiceUnavailable })
	if err := s.Update("gh-token", []byte("value-second")); err != nil {
		t.Fatalf("an update whose version list failed: %v, want nil: the value is stored", err)
	}
	readIs(t, s, "gh-token", "value-second")
	if got, _ := f.enabledVersions("brig-s-gh--token"); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("versions after a failed list: %v, want [1 2]", got)
	}
	f.lockedSet(func() { f.failList = 0 })
	if err := s.Update("gh-token", []byte("value-third")); err != nil {
		t.Fatal(err)
	}
	if got, leaked := f.enabledVersions("brig-s-gh--token"); !slices.Equal(got, []int{3}) || leaked {
		t.Fatalf("versions after the next update: %v, leaked %v; want [3]", got, leaked)
	}
}

// Two updates that overlap can list the same older version, and both
// destroy it. The second destroy is refused because the version is already
// destroyed, and that is success, not a version left behind.
func TestTwoUpdatesThatDestroyOneVersionBothSucceed(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	ctx := context.Background()
	f.put("brig-s-x", nil, []byte("value-old"))
	if _, err := d.Token(ctx); err != nil {
		t.Fatal(err)
	}
	// No destroy is answered until both updates have listed, so both see
	// version 1 and both destroy it.
	var listed sync.WaitGroup
	listed.Add(2)
	inner := f.api.Config.Handler
	f.api.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/versions"):
			inner.ServeHTTP(w, r)
			listed.Done()
			return
		case strings.HasSuffix(r.URL.Path, ":destroy"):
			listed.Wait()
		}
		inner.ServeHTTP(w, r)
	})
	// Each adds its version first, so both versions are in before either
	// lists, then runs the update's destroy.
	var adds sync.WaitGroup
	adds.Add(2)
	left := make([][]string, 2)
	var done sync.WaitGroup
	for i := range 2 {
		done.Add(1)
		go func() {
			defer done.Done()
			v, err := d.addVersion(ctx, "brig-s-x", []byte("value-"+strconv.Itoa(i)))
			adds.Done()
			if err != nil || v.number == "" {
				t.Errorf("update %d: the add gave %+v, %v", i, v, err)
				return
			}
			adds.Wait()
			left[i] = d.destroyOlder(ctx, "brig-s-x", v)
		}()
	}
	done.Wait()
	for i, l := range left {
		if len(l) != 0 {
			t.Errorf("update %d left versions %v, which the other update destroyed", i, l)
		}
	}
	if n := f.callsMatching("/versions/1:destroy"); n != 2 {
		t.Fatalf("version 1 was destroyed %d times, want once by each update", n)
	}
	if n := f.callsMatching("GET /v1/projects/" + f.project + "/secrets/brig-s-x/versions/1"); n != 0 {
		t.Errorf("version 1 was read again %d times; the refusal says it is destroyed", n)
	}
	if got, leaked := f.enabledVersions("brig-s-x"); !slices.Equal(got, []int{3}) || leaked {
		t.Fatalf("versions: %v, leaked %v; want [3]", got, leaked)
	}
}

// The refusal the service gives for a version destroyed already is told
// from every other refusal, on its status and the words of its message.
func TestAlreadyDestroyedMatchesOnlyThatRefusal(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&apiError{code: 400, status: "FAILED_PRECONDITION", message: "SecretVersion.state is already DESTROYED."}, true},
		{&apiError{code: 400, status: "FAILED_PRECONDITION", message: "secretversion.state is ALREADY destroyed"}, true},
		{&apiError{code: 400, status: "FAILED_PRECONDITION", message: "The etag provided does not match the etag of the resource."}, false},
		{&apiError{code: 400, status: "INVALID_ARGUMENT", message: "already DESTROYED"}, false},
		{&apiError{code: 500, status: "FAILED_PRECONDITION", message: "already DESTROYED"}, false},
		{errors.New("already DESTROYED"), false},
		{nil, false},
	} {
		if got := alreadyDestroyed(tc.err); got != tc.want {
			t.Errorf("alreadyDestroyed(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// The versions are listed in pages, so a secret with many older versions,
// one that kept them before the destroy existed, loses all of them.
func TestAnUpdateDestroysOlderVersionsOnEveryPage(t *testing.T) {
	f := newFake(t)
	f.pageSize = 2
	d := f.driver(t)
	f.put("brig-s-x", nil, []byte("value-old"))
	f.lockedSet(func() {
		s := f.secrets["brig-s-x"]
		for range 6 {
			f.appendVersion(s, []byte("value-old"), "ENABLED")
		}
	})
	if err := d.Put(context.Background(), "brig-s-x", []byte("value-new"), remote.Meta{}, remote.UpdateOnly); err != nil {
		t.Fatal(err)
	}
	if got, leaked := f.enabledVersions("brig-s-x"); !slices.Equal(got, []int{8}) || leaked {
		t.Fatalf("versions: %v, leaked %v; want [8]", got, leaked)
	}
}

// The id is deleted and created again between this update's add and the
// rest of it. Numbering starts again at 1, so the new secret's only version
// is "below" the version this update added; it was created after it, so it
// is not destroyed. The patch carries the etag of the secret the update read,
// so it is refused and the new secret keeps the annotations it was created
// with. The update still succeeds: its value was stored.
func TestAnUpdateLeavesASecretCreatedAgainUnderItAlone(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	f.put("brig-s-x", map[string]string{"owner": "old"}, []byte("value-old"))
	var once sync.Once
	inner := f.api.Config.Handler
	f.api.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
		if strings.HasSuffix(r.URL.Path, ":addVersion") {
			once.Do(func() {
				f.lockedSet(func() {
					delete(f.secrets, "brig-s-x")
					s := f.newSecret("brig-s-x", map[string]string{"owner": "new"})
					f.appendVersion(s, []byte("value-of-the-new-secret"), "ENABLED")
					f.secrets["brig-s-x"] = s
				})
			})
		}
	})
	if err := d.Put(context.Background(), "brig-s-x", []byte("value-new"), remote.Meta{}, remote.UpdateOnly); err != nil {
		t.Fatalf("the update: %v, want nil: its value was stored", err)
	}
	if got, _ := f.enabledVersions("brig-s-x"); !slices.Equal(got, []int{1}) {
		t.Fatalf("the new secret's versions: %v, want [1] still enabled", got)
	}
	f.mu.Lock()
	a := maps.Clone(f.secrets["brig-s-x"].annotations)
	f.mu.Unlock()
	if !maps.Equal(a, map[string]string{"owner": "new"}) {
		t.Fatalf("the new secret's annotations: %v, want those it was created with", a)
	}
	if n := f.callsMatching("PATCH"); n != 1 {
		t.Fatalf("%d patches, want the one that was refused", n)
	}
	if v, _, err := d.Get(context.Background(), "brig-s-x"); err != nil || string(v) != "value-of-the-new-secret" {
		t.Fatalf("Get: %q, %v; want the new secret's value", v, err)
	}
}

// Each destroy carries the etag the list gave. A version another writer
// changed after the list, here by disabling it, is refused for its stale
// etag, read again, and left, since it is not destroyed; the next update
// lists it afresh and destroys it.
func TestADestroyWithAStaleEtagLeavesTheVersionForTheNextUpdate(t *testing.T) {
	f := newFake(t)
	s := store(t, f.driver(t), "brig-s-")
	if err := s.Create("gh-token", []byte("value-first")); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	inner := f.api.Config.Handler
	f.api.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
		if strings.HasSuffix(r.URL.Path, "/versions") {
			once.Do(func() { f.lockedSet(func() { f.setState(f.secrets["brig-s-gh--token"], 1, "DISABLED") }) })
		}
	})
	if err := s.Update("gh-token", []byte("value-second")); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.enabledVersions("brig-s-gh--token"); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("versions after a destroy with a stale etag: %v, want [1 2]: version 1 left", got)
	}
	if n := f.callsMatching("GET /v1/projects/" + f.project + "/secrets/brig-s-gh--token/versions/1"); n != 1 {
		t.Fatalf("version 1 was read again %d times after its stale etag, want once", n)
	}
	if err := s.Update("gh-token", []byte("value-third")); err != nil {
		t.Fatal(err)
	}
	if got, leaked := f.enabledVersions("brig-s-gh--token"); !slices.Equal(got, []int{3}) || leaked {
		t.Fatalf("versions after the next update: %v, leaked %v; want [3]", got, leaked)
	}
}

// Destroyed versions stay in the API's list for good. The update lists only
// the versions that are not destroyed, so a secret renewed hundreds of times
// costs one page per update, not one more page per hundred renewals. A
// disabled older version is listed, and destroyed.
func TestManyDestroyedVersionsCostOneListPage(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	f.put("brig-s-x", nil, []byte("value-old"))
	f.lockedSet(func() {
		s := f.secrets["brig-s-x"]
		f.setState(s, 1, "DESTROYED")
		for range 3 * pageSize {
			f.appendVersion(s, nil, "DESTROYED")
		}
		f.appendVersion(s, []byte("value-disabled"), "DISABLED")
		f.appendVersion(s, []byte("value-current"), "ENABLED")
	})
	n := f.callCount()
	if err := d.Put(context.Background(), "brig-s-x", []byte("value-new"), remote.Meta{}, remote.UpdateOnly); err != nil {
		t.Fatal(err)
	}
	var lists []string
	for _, c := range f.callsSince(n) {
		if strings.Contains(c, "/versions?") {
			lists = append(lists, c)
		}
	}
	if len(lists) != 1 {
		t.Fatalf("the update listed %d pages of versions, want one: %q", len(lists), lists)
	}
	if !strings.Contains(lists[0], "filter=state%3AENABLED%20OR%20state%3ADISABLED") {
		t.Errorf("the list %q does not ask for the versions that are not destroyed", lists[0])
	}
	if got, leaked := f.enabledVersions("brig-s-x"); !slices.Equal(got, []int{3*pageSize + 4}) || leaked {
		t.Fatalf("versions: %v, leaked %v; want the new one alone, the disabled one destroyed", got, leaked)
	}
	// The fake refuses a filter it does not model, so the driver's filter
	// above is one it honoured, not one it ignored.
	err := d.do(context.Background(), request{method: http.MethodGet, path: secretPath("brig-s-x") + "/versions",
		query: url.Values{"filter": {"state:ENABLED"}, "pageSize": {"1"}}}, nil)
	var e *apiError
	if !errors.As(err, &e) || e.code != http.StatusBadRequest {
		t.Fatalf("a filter the fake does not model: %v, want 400", err)
	}
}

// A destroy that fails under a server that quotes its requests puts neither
// the value nor the token into an error: the update returns none, since the
// value is stored, and an update that does fail, at the add, returns an
// error that holds neither.
func TestAFailedDestroyCarriesNoValueOrToken(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	s := store(t, d, "brig-s-")
	if err := s.Create("gh-token", []byte("value-first")); err != nil {
		t.Fatal(err)
	}
	value := []byte("value-that-must-never-be-quoted-on-destroy")
	f.lockedSet(func() { f.echo, f.failDestroy = true, http.StatusInternalServerError })
	if err := s.Update("gh-token", value); err != nil {
		t.Fatalf("an update whose destroy failed: %v, want nil", err)
	}
	f.lockedSet(func() { f.failVersion = http.StatusInternalServerError })
	for name, err := range map[string]error{
		"store":  s.Update("gh-token", value),
		"driver": d.Put(context.Background(), "brig-s-gh--token", value, remote.Meta{}, remote.UpdateOnly),
	} {
		if err == nil {
			t.Fatalf("%s: an update whose add failed succeeded", name)
		}
		msg := err.Error()
		for _, form := range valueForms(value) {
			if strings.Contains(msg, form) {
				t.Errorf("%s: the error carries the value: %q", name, msg)
			}
		}
		if strings.Contains(msg, "fake-token") || strings.Contains(msg, "Bearer") {
			t.Errorf("%s: the error carries the token: %q", name, msg)
		}
	}
}

// readIs fails unless name reads as want through s.
func readIs(t *testing.T, s *remote.Store, name, want string) {
	t.Helper()
	v, err := s.Read(name)
	if err != nil || string(v) != want {
		t.Fatalf("Read %s: %q, %v; want %q", name, v, err, want)
	}
}

// A read through the store is one call, the access of the latest version.
// The broker reads a static credential on every request it proxies, and a
// second call for metadata Read drops halved what a busy run could make
// within the project's quota. A missing secret costs one more call, the get
// that tells it from a secret with no version.
func TestAStoreReadIsOneCall(t *testing.T) {
	f := newFake(t)
	s := store(t, f.driver(t), "brig-s-")
	f.put("brig-s-gh--token", map[string]string{annFrom: "env:GH_TOKEN"}, []byte("value-one"))
	n := f.callCount()
	readIs(t, s, "gh-token", "value-one")
	if calls := f.callsSince(n); len(calls) != 1 || !strings.HasSuffix(calls[0], "/secrets/brig-s-gh--token/versions/latest:access") {
		t.Errorf("a read made %q, want the access alone", calls)
	}
	n = f.callCount()
	if _, err := s.Read("missing"); !errors.Is(err, remote.ErrNotFound) {
		t.Fatalf("Read of a missing secret: %v", err)
	}
	if calls := f.callsSince(n); len(calls) != 2 {
		t.Errorf("a read of a missing secret made %q, want the access and the get", calls)
	}
}

// Read answers as Get does for every case Get tells apart: a value, a missing
// secret, a disabled latest version, a secret with no version that is young,
// and one that is old.
func TestReadAnswersAsGetDoes(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	ctx := context.Background()
	f.put("brig-s-a", nil, []byte("value-a"))
	f.put("brig-s-off", nil, []byte("value-off"))
	f.lockedSet(func() { f.secrets["brig-s-off"].disabled = true })
	f.lockedSet(func() { f.secrets["brig-s-young"] = f.newSecret("brig-s-young", nil) })
	f.lockedSet(func() { f.secrets["brig-s-old"] = f.newSecret("brig-s-old", nil) })
	f.age("brig-s-young", time.Now())
	f.age("brig-s-old", time.Now().Add(-time.Hour))
	for id, want := range map[string]error{
		"brig-s-a": nil, "brig-s-missing": remote.ErrNotFound, "brig-s-off": remote.ErrNotFound,
		"brig-s-young": remote.ErrNotFound, "brig-s-old": remote.ErrDamaged,
	} {
		gv, _, gerr := d.Get(ctx, id)
		rv, rerr := d.Read(ctx, id)
		if !errors.Is(rerr, want) || (want == nil && rerr != nil) {
			t.Errorf("%s: Read = %v, want %v", id, rerr, want)
		}
		if string(gv) != string(rv) || errors.Is(gerr, remote.ErrNotFound) != errors.Is(rerr, remote.ErrNotFound) ||
			errors.Is(gerr, remote.ErrDamaged) != errors.Is(rerr, remote.ErrDamaged) || (gerr == nil) != (rerr == nil) {
			t.Errorf("%s: Get = %q, %v; Read = %q, %v", id, gv, gerr, rv, rerr)
		}
	}
}

// A 429 is sent again after the wait its Retry-After asks for, at most
// twice, so a burst over the project's quota does not fail a proxied request.
// A wait over the bound is not waited for, and the third 429 is returned.
func TestA429IsSentAgainWithinABound(t *testing.T) {
	for _, tc := range []struct {
		name       string
		throttle   int
		retryAfter string
		waits      []time.Duration
		ok         bool
	}{
		{"once, asking for a second", 1, "1", []time.Duration{time.Second}, true},
		{"twice, asking for nothing", 2, "", []time.Duration{throttleWait, throttleWait}, true},
		{"with a date", 1, "Tue, 01 Dec 2026 12:00:03 GMT", []time.Duration{3 * time.Second}, true},
		{"three times", 3, "0", []time.Duration{0, 0}, false},
		{"asking for a minute", 1, "60", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			d := f.driver(t)
			d.now = func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }
			var waits []time.Duration
			d.sleep = func(_ context.Context, w time.Duration) error { waits = append(waits, w); return nil }
			f.put("brig-s-a", nil, []byte("value-a"))
			f.lockedSet(func() { f.throttle, f.retryAfter = tc.throttle, tc.retryAfter })
			n := f.callCount()
			v, err := d.Read(context.Background(), "brig-s-a")
			if tc.ok && (err != nil || string(v) != "value-a") {
				t.Fatalf("Read = %q, %v; want the value after the retries", v, err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "429")) {
				t.Fatalf("Read = %q, %v; want the 429", v, err)
			}
			if fmt.Sprint(waits) != fmt.Sprint(tc.waits) {
				t.Errorf("waits %v, want %v", waits, tc.waits)
			}
			if got, want := len(f.callsSince(n)), len(tc.waits)+1; got != want {
				t.Errorf("%d calls, want %d", got, want)
			}
		})
	}
}

// A caller whose context ends during the wait gets its context's error.
func TestA429WaitEndsWithTheCaller(t *testing.T) {
	f := newFake(t)
	d := f.driver(t)
	f.put("brig-s-a", nil, []byte("value-a"))
	f.lockedSet(func() { f.throttle, f.retryAfter = 1, "5" })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := d.Read(ctx, "brig-s-a")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Errorf("Read = %v after %s, want the deadline at once", err, time.Since(start))
	}
}
