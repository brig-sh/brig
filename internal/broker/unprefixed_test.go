package broker

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// mediaRoute is a gcp route whose storage service reads the objects of bkt
// and uploads to it, with the media paths gcloud uses for both.
func mediaRoute(t *testing.T) Route {
	return gcpRoute(t,
		gcpService("storage", []string{"GET", "HEAD", "POST", "PUT"}, []string{
			"/storage/v1/b/bkt/o/*",
			"/download/storage/v1/b/bkt/o/*",
			"/upload/storage/v1/b/bkt/o",
			"/resumable/upload/storage/v1/b/bkt/o",
		}),
		gcpService("cloudresourcemanager", []string{"GET"}, nil))
}

// mediaRig is a rig with the gcp route rt, every service of it pointed at
// up, where every request arrives on the divert socket of brig-a.
func mediaRig(t *testing.T, up *upstream, rt Route, opts ...rigOption) *rig {
	t.Helper()
	return gcpRig(t, up, rt, append([]rigOption{arrivesOn("brig-a")}, opts...)...)
}

// doAt sends one request with the given Host and body to the broker, and
// waits for its audit line.
func (r *rig) doAt(host, method, path string, h http.Header, body string) (*http.Response, string) {
	r.t.Helper()
	req, err := http.NewRequest(method, r.srv.URL+path, strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Host = host
	for k, v := range h {
		req.Header[k] = v
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	r.lines++
	r.waitAudit(r.lines)
	return resp, string(got)
}

// The download URL gcloud takes from mediaLink, on the host of its endpoint
// override, is served on the route of the sandbox it arrived from.
func TestServicesRouteServesAnUnprefixedDownload(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	tok := r.mint("brig-a", "gcp")
	for _, host := range []string{"brig.internal", "brig.internal:443", "BRIG.INTERNAL."} {
		for _, method := range []string{"GET", "HEAD"} {
			resp, _ := r.doAt(host, method, "/download/storage/v1/b/bkt/o/dir%2Ffile?generation=1&alt=media", bearer(tok), "")
			wantStatus(t, resp, http.StatusOK)
			got := up.last(t)
			if got.method != method || got.path != "/download/storage/v1/b/bkt/o/dir%2Ffile" ||
				got.rawQuery != "generation=1&alt=media" {
				t.Errorf("%s %s: upstream got %s %s?%s", host, method, got.method, got.path, got.rawQuery)
			}
			if a := got.header.Get("Authorization"); a != "Bearer "+fakeGCPToken {
				t.Errorf("upstream Authorization = %q, want the real bearer", a)
			}
			for name, vs := range got.header {
				for _, v := range vs {
					if strings.Contains(v, tok) {
						t.Errorf("the session token reached the upstream in %s", name)
					}
				}
			}
			wantAudit(t, r.lastAudit(), "status=200", "sandbox=brig-a", "route=gcp", "arrived=brig-a",
				"path=/storage/download/storage/v1/b/bkt/o/dir/file")
		}
	}
}

// The start of an upload, simple or resumable, and each chunk of a resumable
// one, are served the same way.
func TestServicesRouteServesAnUnprefixedUpload(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	tok := r.mint("brig-a", "gcp")
	for _, tc := range []struct{ method, path, upstream string }{
		{"POST", "/upload/storage/v1/b/bkt/o?alt=json&uploadType=multipart", "/upload/storage/v1/b/bkt/o"},
		{"POST", "/resumable/upload/storage/v1/b/bkt/o?alt=json&uploadType=resumable", "/resumable/upload/storage/v1/b/bkt/o"},
		{"PUT", "/upload/storage/v1/b/bkt/o?uploadType=resumable&name=x&upload_id=abc", "/upload/storage/v1/b/bkt/o"},
		// Cloud Storage answers a resumable upload started there with a
		// Location on the same path, so gcloud sends each chunk to it.
		{"PUT", "/resumable/upload/storage/v1/b/bkt/o?alt=json&uploadType=resumable&upload_id=abc", "/resumable/upload/storage/v1/b/bkt/o"},
	} {
		resp, _ := r.doAt("brig.internal", tc.method, tc.path, bearer(tok), "object bytes")
		wantStatus(t, resp, http.StatusOK)
		got := up.last(t)
		if got.method != tc.method || got.path != tc.upstream || got.body != "object bytes" {
			t.Errorf("%s %s: upstream got %s %s with body %q", tc.method, tc.path, got.method, got.path, got.body)
		}
		wantAudit(t, r.lastAudit(), "status=200", "sandbox=brig-a", "route=gcp", "path=/storage"+tc.upstream)
	}
}

func TestServicesRouteRefusesAnUnprefixedDownloadWithoutAToken(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", nil, "")
	wantStatus(t, resp, http.StatusUnauthorized)
	wantAudit(t, r.lastAudit(), "status=401", "check=token", "arrived=brig-a")
	wantRefusedBeforeResolve(t, r, 0)
}

// A token of another sandbox does not open the route of the sandbox the
// request arrived from, though both have the route.
func TestServicesRouteRefusesAnUnprefixedDownloadWithAnotherSandboxsToken(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	for _, path := range []string{
		"/download/storage/v1/b/bkt/o/x?alt=media",
		"/upload/storage/v1/b/bkt/o?uploadType=media&name=x",
	} {
		method := "GET"
		if strings.HasPrefix(path, "/upload/") {
			method = "POST"
		}
		resp, _ := r.doAt("brig.internal", method, path, bearer(r.mint("brig-b", "gcp")), "")
		wantStatus(t, resp, http.StatusUnauthorized)
		wantAudit(t, r.lastAudit(), "status=401", "check=signature", "arrived=brig-a")
	}
	wantRefusedBeforeResolve(t, r, 0)
}

// The token of another route of the same sandbox does not open the route with
// services.
func TestServicesRouteRefusesAnUnprefixedDownloadWithAnotherRoutesToken(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t), withSandboxes(Sandbox{ID: "brig-a", Profile: "claude-code",
		Routes: []Route{mediaRoute(t), customRoute(t, "inventory", up.URL, nil)}}))
	resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", bearer(r.mint("brig-a", "inventory")), "")
	wantStatus(t, resp, http.StatusUnauthorized)
	wantAudit(t, r.lastAudit(), "status=401", "check=token.route", "arrived=brig-a")
	wantRefusedBeforeResolve(t, r, 0)
}

// Without the route prefix the broker serves the media paths alone, with the
// methods gcloud sends to each, and every other path still names no route. A
// valid token does not change that.
func TestServicesRouteServesNoOtherUnprefixedPath(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	tok := r.mint("brig-a", "gcp")
	for _, tc := range []struct{ method, path string }{
		// The JSON API outside its media paths, and the route's own path
		// without the sandbox.
		{"GET", "/storage/v1/b/bkt/o/x"},
		{"GET", "/storage/download/storage/v1/b/bkt/o/x?alt=media"},
		{"GET", "/r/gcp/storage/download/storage/v1/b/bkt/o/x?alt=media"},
		// The prefix as the guest escaped it, doubled, cased or shortened.
		{"GET", "/download%2Fstorage/v1/b/bkt/o/x"},
		{"GET", "/download/storage%2Fv1/b/bkt/o/x"},
		{"GET", "//download/storage/v1/b/bkt/o/x"},
		{"GET", "/Download/storage/v1/b/bkt/o/x"},
		{"GET", "/download/storage/v1"},
		{"GET", "/download/storage/v2/b/bkt/o/x"},
		{"GET", "/upload/storage/v2/b/bkt/o"},
		// A method gcloud does not send there.
		{"POST", "/download/storage/v1/b/bkt/o/x"},
		{"PUT", "/download/storage/v1/b/bkt/o/x"},
		{"DELETE", "/download/storage/v1/b/bkt/o/x"},
		{"GET", "/upload/storage/v1/b/bkt/o"},
		{"DELETE", "/upload/storage/v1/b/bkt/o?upload_id=abc"},
		{"PATCH", "/upload/storage/v1/b/bkt/o"},
		{"GET", "/resumable/upload/storage/v1/b/bkt/o"},
	} {
		resp, _ := r.doAt("brig.internal", tc.method, tc.path, bearer(tok), "")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: status %d, want 404", tc.method, tc.path, resp.StatusCode)
		}
		wantAudit(t, r.lastAudit(), "status=404", "check=path")
	}
	wantRefusedBeforeResolve(t, r, 0)
}

// A request that arrived where no sandbox reaches the broker, such as the
// loopback port, names no sandbox, and the path names none either.
func TestServicesRouteRefusesAnUnprefixedDownloadWithoutArrival(t *testing.T) {
	up := newUpstream(t, nil)
	r := gcpRig(t, up, mediaRoute(t))
	resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", bearer(r.mint("brig-a", "gcp")), "")
	wantStatus(t, resp, http.StatusNotFound)
	wantAudit(t, r.lastAudit(), "status=404", "check=arrival")
	wantRefusedBeforeResolve(t, r, 0)
}

// The link-local address serves routes that vend alone: the token of any
// other route would cross the link readable.
func TestServicesRouteRefusesAnUnprefixedDownloadInClearText(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t), func(c *Config) { c.VendOnly = func(*http.Request) bool { return true } })
	resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", bearer(r.mint("brig-a", "gcp")), "")
	wantStatus(t, resp, http.StatusNotFound)
	wantAudit(t, r.lastAudit(), "status=404", "check=arrival")
	wantRefusedBeforeResolve(t, r, 0)
}

// Only bare brig.internal, the host gcloud swaps in, takes the path without
// the prefix.
func TestServicesRouteRefusesAnUnprefixedDownloadOnAnotherHost(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	tok := r.mint("brig-a", "gcp")
	for _, tc := range []struct{ host, check string }{
		{"storage.googleapis.com", "check=path"},
		{"127.0.0.1", "check=path"},
		{"brig.internal.example.com", "check=path"},
		{"notbrig.internal", "check=path"},
		// A host route's name is read as that route, and the gcp route is
		// not a host route.
		{"gcp.brig.internal", "check=route.mode"},
		{"storage.brig.internal", "check=route"},
	} {
		resp, _ := r.doAt(tc.host, "GET", "/download/storage/v1/b/bkt/o/x?alt=media", bearer(tok), "")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", tc.host, resp.StatusCode)
		}
		wantAudit(t, r.lastAudit(), "status=404", tc.check)
	}
	wantRefusedBeforeResolve(t, r, 0)
}

func TestServicesRouteRefusesAnUnprefixedDownloadWithoutAServicesRoute(t *testing.T) {
	t.Run("no route with services", func(t *testing.T) {
		up := newUpstream(t, nil)
		r := newRig(t, up, nil, arrivesOn("brig-a"), withSandboxes(Sandbox{ID: "brig-a", Profile: "claude-code",
			Routes: []Route{customRoute(t, "inventory", up.URL, nil)}}))
		resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", bearer(r.mint("brig-a", "inventory")), "")
		wantStatus(t, resp, http.StatusNotFound)
		wantAudit(t, r.lastAudit(), "status=404", "check=route")
		wantRefusedBeforeResolve(t, r, 0)
	})
	t.Run("sandbox not registered", func(t *testing.T) {
		up := newUpstream(t, nil)
		r := gcpRig(t, up, mediaRoute(t), arrivesOn("brig-z"))
		resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", bearer(r.mint("brig-a", "gcp")), "")
		wantStatus(t, resp, http.StatusNotFound)
		wantAudit(t, r.lastAudit(), "status=404", "check=sandbox")
		wantRefusedBeforeResolve(t, r, 0)
	})
}

// The storage service's request.allow applies to the path without the prefix
// as to the path with it.
func TestServicesRouteChecksTheStorageAllowOnAnUnprefixedDownload(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, gcpRoute(t, gcpService("storage", []string{"GET"}, []string{
		"/download/storage/v1/b/bkt/o/reports%2F*",
	})))
	tok := r.mint("brig-a", "gcp")
	resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/reports%2Fq1?alt=media", bearer(tok), "")
	wantStatus(t, resp, http.StatusOK)
	resp, body := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/other%2Fx?alt=media", bearer(tok), "")
	wantStatus(t, resp, http.StatusForbidden)
	if want := `reason:  path "/download/storage/v1/b/bkt/o/other%2Fx" is not in the allow list [/download/storage/v1/b/bkt/o/reports%2F*]`; !strings.Contains(body, want) {
		t.Errorf("body\n%s\nwant a line\n%s", body, want)
	}
	wantAudit(t, r.lastAudit(), "status=403", "check=request.allow.paths", "services[storage]")
	// An upload is not in this list.
	resp, _ = r.doAt("brig.internal", "POST", "/upload/storage/v1/b/bkt/o?uploadType=media&name=reports%2Fq2", bearer(tok), "x")
	wantStatus(t, resp, http.StatusForbidden)
	wantAudit(t, r.lastAudit(), "status=403", "check=request.allow.methods")
	if n := up.count(); n != 1 {
		t.Fatalf("the upstream saw %d requests, want the one allowed", n)
	}

	t.Run("storage not listed", func(t *testing.T) {
		up := newUpstream(t, nil)
		r := mediaRig(t, up, gcpRoute(t, gcpService("cloudresourcemanager", []string{"GET"}, nil)))
		resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", bearer(r.mint("brig-a", "gcp")), "")
		wantStatus(t, resp, http.StatusForbidden)
		wantAudit(t, r.lastAudit(), "status=403", "check=request.services")
		wantRefusedBeforeResolve(t, r, 0)
	})
}

// An upload is checked against the storage service's request.allow too: a
// list that allows uploads to one bucket refuses the start of an upload, and
// a chunk of a resumable one, to another, before the credential is read.
func TestServicesRouteChecksTheStorageAllowOnAnUnprefixedUpload(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, gcpRoute(t, gcpService("storage", []string{"POST", "PUT"}, []string{
		"/upload/storage/v1/b/bkt/o",
		"/resumable/upload/storage/v1/b/bkt/o",
	})))
	tok := r.mint("brig-a", "gcp")
	for _, tc := range []struct{ method, path string }{
		{"POST", "/upload/storage/v1/b/other/o?uploadType=multipart"},
		{"POST", "/resumable/upload/storage/v1/b/other/o?uploadType=resumable"},
		{"PUT", "/upload/storage/v1/b/other/o?uploadType=resumable&upload_id=abc"},
		{"PUT", "/resumable/upload/storage/v1/b/other/o?uploadType=resumable&upload_id=abc"},
	} {
		resp, _ := r.doAt("brig.internal", tc.method, tc.path, bearer(tok), "object bytes")
		wantStatus(t, resp, http.StatusForbidden)
		wantAudit(t, r.lastAudit(), "status=403", "check=request.allow.paths", "services[storage]")
	}
	wantRefusedBeforeResolve(t, r, 0)
}

// With rules, the storage service gives uploads their methods and reads
// theirs: the object update and the bucket update are refused, with or
// without the route prefix, before the credential is read.
func TestServicesRouteChecksStorageRulesOnAnUnprefixedRequest(t *testing.T) {
	up := newUpstream(t, nil)
	svc := v1alpha1.Service{Name: "storage", Request: &v1alpha1.RequestPolicy{Allow: &v1alpha1.RequestAllow{
		Rules: []v1alpha1.AllowRule{
			{Methods: []string{"GET"}, Paths: []string{
				"/storage/v1/b/bkt/storageLayout", "/storage/v1/b/bkt/o/*", "/download/storage/v1/b/bkt/o/*",
			}},
			{Methods: []string{"POST", "PUT"}, Paths: []string{
				"/upload/storage/v1/b/bkt/o", "/resumable/upload/storage/v1/b/bkt/o",
			}},
		},
	}}}
	r := mediaRig(t, up, gcpRoute(t, svc))
	tok := r.mint("brig-a", "gcp")
	for _, tc := range []struct{ host, method, path string }{
		{"brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media"},
		{"brig.internal", "POST", "/upload/storage/v1/b/bkt/o?uploadType=multipart"},
		{"brig.internal", "PUT", "/resumable/upload/storage/v1/b/bkt/o?uploadType=resumable&upload_id=abc"},
	} {
		resp, _ := r.doAt(tc.host, tc.method, tc.path, bearer(tok), "x")
		wantStatus(t, resp, http.StatusOK)
	}
	served := up.count()
	for _, tc := range []struct{ method, path string }{
		{"PUT", "/brig-a/r/gcp/storage/storage/v1/b/bkt/o/x"},
		{"PUT", "/brig-a/r/gcp/storage/storage/v1/b/bkt"},
		{"POST", "/brig-a/r/gcp/storage/storage/v1/b/bkt/o/x"},
		{"POST", "/upload/storage/v1/b/other/o?uploadType=multipart"},
		{"PUT", "/upload/storage/v1/b/bkt/o/x?uploadType=multipart"},
	} {
		resp, body := r.doAt("brig.internal", tc.method, tc.path, bearer(tok), "{}")
		wantStatus(t, resp, http.StatusForbidden)
		if !strings.Contains(body, "matches no rule of the allow list") {
			t.Errorf("%s %s: body\n%s\nwant the rules named", tc.method, tc.path, body)
		}
		wantAudit(t, r.lastAudit(), "status=403", "check=request.allow.rules", "services[storage]")
	}
	if n := up.count(); n != served {
		t.Fatalf("the upstream saw %d requests after the refusals, want %d", n, served)
	}
	if res, _ := r.creds.counts(); res != served {
		t.Fatalf("Resolve ran %d times, want %d, one per request served", res, served)
	}
}

func TestServicesRouteRefusesADotSegmentInAnUnprefixedDownload(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	tok := r.mint("brig-a", "gcp")
	for _, tc := range []struct{ method, path string }{
		{"GET", "/download/storage/v1/b/bkt/o/a%2F..%2Fb?alt=media"},
		{"GET", "/download/storage/v1/b/bkt/o/a%2F%2e%2e%2Fb?alt=media"},
		{"GET", "/download/storage/v1/b/bkt/../other/o/x?alt=media"},
		{"GET", "/download/storage/v1/b/bkt/o/..?alt=media"},
		{"GET", "/download/storage/v1/b/bk%2Ft/o/x?alt=media"},
		{"POST", "/upload/storage/v1/b/bkt/./o?uploadType=media&name=x"},
		{"PUT", "/upload/storage/v1/b/bkt//o?upload_id=abc"},
	} {
		resp, _ := r.doAt("brig.internal", tc.method, tc.path, bearer(tok), "")
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s %s: status %d, want 400", tc.method, tc.path, resp.StatusCode)
		}
		wantAudit(t, r.lastAudit(), "status=400", "check=path")
	}
	wantRefusedBeforeResolve(t, r, 0)
}

func TestServicesRouteRefusesMethodOverrideOnAnUnprefixedDownload(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	tok := r.mint("brig-a", "gcp")
	h := bearer(tok)
	h.Set("X-HTTP-Method-Override", "DELETE")
	resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media", h, "")
	wantStatus(t, resp, http.StatusForbidden)
	wantAudit(t, r.lastAudit(), "status=403", "check=request.method-override")
	resp, _ = r.doAt("brig.internal", "POST", "/upload/storage/v1/b/bkt/o?uploadType=media&name=x&%24httpMethod=DELETE", bearer(tok), "")
	wantStatus(t, resp, http.StatusForbidden)
	wantAudit(t, r.lastAudit(), "status=403", "check=request.method-override")
	wantRefusedBeforeResolve(t, r, 0)
}

func TestServicesRouteRefusesAPlaceholderInAnUnprefixedDownload(t *testing.T) {
	up := newUpstream(t, nil)
	r := mediaRig(t, up, mediaRoute(t))
	tok := r.mint("brig-a", "gcp")
	resp, _ := r.doAt("brig.internal", "GET", "/download/storage/v1/b/bkt/o/x?alt=media&t="+tok, bearer(tok), "")
	wantStatus(t, resp, http.StatusForbidden)
	wantAudit(t, r.lastAudit(), "status=403", "check=placeholder")
	wantRefusedBeforeResolve(t, r, 0)
}

// A request without the route prefix names no route, so a sandbox has one
// route that such a request can be served on.
func TestAddSandboxRefusesTwoRoutesWithServices(t *testing.T) {
	second := mediaRoute(t)
	second.Route.Name = "gcp2"
	_, err := New(Config{HostKey: testHostKey, Credentials: newFakeCreds(),
		Sandboxes: []Sandbox{{ID: "brig-a", Profile: "claude-code", Routes: []Route{mediaRoute(t), second}}}})
	if err == nil || !strings.Contains(err.Error(), "sandbox brig-a has two routes with services, gcp and gcp2; register only one route with services per sandbox") {
		t.Fatalf("New = %v, want a refusal of the second route with services", err)
	}
}
