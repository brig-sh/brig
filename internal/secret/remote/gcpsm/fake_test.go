package gcpsm

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fake is just enough of the metadata server and the Secret Manager API v1
// for the driver: the token, create with its conflict, addVersion, access of
// the latest version, get, patch of the annotations, delete, list with a
// filter and pages, and the list, get and destroy of versions, each with the
// status codes the real API returns. It is in
// a _test.go file, so no binary can link it.
type fake struct {
	t       *testing.T
	project string
	// number is the project number, which the real API puts in a secret's
	// name in place of the id.
	number string

	mu      sync.Mutex
	secrets map[string]*fakeSecret
	seq     int
	// etags numbers every etag the fake hands out, of a secret or of a
	// version, so no two are alike, across a delete and a create too.
	etags int
	// ticks is the fake's clock: each createTime is a millisecond after the
	// one before, so two are never equal, as two real ones are not.
	ticks int
	// tokens is the number of tokens the metadata server handed out, token
	// the latest, and valid those the API takes. Each token stays valid
	// until a test revokes it, as a real one does until it expires.
	tokens int
	token  string
	valid  map[string]bool
	// tokenTTL is the expires_in of a token, in seconds.
	tokenTTL int
	// noFlavor leaves Metadata-Flavor off the metadata server's answer.
	noFlavor bool
	// failVersion makes every addVersion fail with this status.
	failVersion int
	// failDestroy makes every destroy of a version fail with this status.
	failDestroy int
	// failPatch makes every patch of a secret fail with this status, and
	// failList every list of a secret's versions.
	failPatch int
	failList  int
	// failDelete makes every delete of a secret fail with this status.
	failDelete int
	// raceVersion, when set, is added to a secret as a new enabled version
	// the next time its versions are listed, once: another writer's update
	// that lands between this writer's add and its list.
	raceVersion []byte
	// forbid makes every API call fail with 403, with forbidMessage as
	// error.message when it is set.
	forbid        bool
	forbidMessage string
	// echo makes every API failure quote the request's body and headers in
	// error.message, as a careless server might.
	echo bool
	// throttle is the number of API calls still to answer 429
	// RESOURCE_EXHAUSTED, as a project over its quota is answered, with
	// retryAfter as the Retry-After header when it is set.
	throttle   int
	retryAfter string
	// redirect makes every API call answer with a redirect to redirectTo.
	redirectTo string
	// before, when set, runs once, outside the fake's lock, before the
	// first request whose "METHOD path" contains beforeCall is served. It is
	// cleared before it runs, so another writer it runs is served as usual:
	// it puts that writer's whole update between two requests of this one.
	before     func()
	beforeCall string
	// date, when set, is the Date of each answer, and "" sends none.
	date *string
	// pageSize, when set, overrides the page size the client asks for.
	pageSize int
	// calls records each API request as "METHOD path", and "?query" when
	// it has one.
	calls []string

	meta *httptest.Server
	api  *httptest.Server
}

type fakeSecret struct {
	id          string
	annotations map[string]string
	created     time.Time
	// createTime, when set, is the secret's createTime as the fake answers
	// it, verbatim, in place of created; "" leaves it out.
	createTime *string
	seq        int
	// etag is the secret's etag. A patch changes it; a new version does not.
	etag string
	// versions are the payloads by version number less one; a destroyed
	// version's payload is nil. states are their states: ENABLED, DISABLED
	// or DESTROYED. vetags and vcreated are their etags and createTimes; a
	// version's etag changes with its state.
	versions [][]byte
	states   []string
	vetags   []string
	vcreated []time.Time
	disabled bool
}

// nextEtag is an etag no other secret or version has had. The caller holds
// f.mu.
func (f *fake) nextEtag() string {
	f.etags++
	return `"` + strconv.Itoa(f.etags) + `"`
}

// now is the fake's clock. The caller holds f.mu.
func (f *fake) now() time.Time {
	f.ticks++
	return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC).Add(time.Duration(f.ticks) * time.Millisecond)
}

// newSecret makes a secret with no version. The caller holds f.mu.
func (f *fake) newSecret(id string, annotations map[string]string) *fakeSecret {
	f.seq++
	return &fakeSecret{id: id, annotations: annotations, created: f.now(), seq: f.seq, etag: f.nextEtag()}
}

// appendVersion adds a version to s in state, and returns its number. The
// caller holds f.mu.
func (f *fake) appendVersion(s *fakeSecret, value []byte, state string) int {
	s.versions, s.states = append(s.versions, value), append(s.states, state)
	s.vetags, s.vcreated = append(s.vetags, f.nextEtag()), append(s.vcreated, f.now())
	return len(s.versions)
}

// setState moves version n of s to state, with a new etag. The caller holds
// f.mu.
func (f *fake) setState(s *fakeSecret, n int, state string) {
	s.states[n-1], s.vetags[n-1] = state, f.nextEtag()
	if state == "DESTROYED" {
		s.versions[n-1] = nil
	}
}

// version renders version n of s as the API does.
func (f *fake) version(s *fakeSecret, n int) map[string]any {
	return map[string]any{
		"name":       fmt.Sprintf("projects/%s/secrets/%s/versions/%d", f.number, s.id, n),
		"state":      s.states[n-1],
		"etag":       s.vetags[n-1],
		"createTime": s.vcreated[n-1].Format(time.RFC3339Nano),
	}
}

// enabled returns the numbers of the versions of s that are not destroyed.
func (s *fakeSecret) enabled() []int {
	var out []int
	for i, st := range s.states {
		if st != "DESTROYED" {
			out = append(out, i+1)
		}
	}
	return out
}

// newFake starts the two servers, stopped when the test ends.
func newFake(t *testing.T) *fake {
	f := &fake{t: t, project: "brig-test-project", number: "123456789012", secrets: map[string]*fakeSecret{}, tokenTTL: 3600,
		valid: map[string]bool{}}
	f.meta = httptest.NewServer(http.HandlerFunc(f.serveMetadata))
	f.api = httptest.NewServer(http.HandlerFunc(f.serveAPI))
	t.Cleanup(f.meta.Close)
	t.Cleanup(f.api.Close)
	return f
}

// driver returns a driver for the fake's project pointed at its servers.
func (f *fake) driver(t *testing.T) *Driver {
	t.Helper()
	d, err := New(f.project)
	if err != nil {
		t.Fatal(err)
	}
	d.metadataBase = f.meta.URL + "/computeMetadata/v1"
	d.apiBase = f.api.URL + "/v1"
	return d
}

func (f *fake) serveMetadata(w http.ResponseWriter, r *http.Request) {
	if !f.noFlavor {
		w.Header().Set("Metadata-Flavor", "Google")
	}
	if r.Header.Get("Metadata-Flavor") != "Google" {
		http.Error(w, "Missing Metadata-Flavor:Google header.", http.StatusForbidden)
		return
	}
	if r.Header.Get("X-Forwarded-For") != "" {
		http.Error(w, "proxied", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/computeMetadata/v1"+tokenPath {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	f.tokens++
	f.token = fmt.Sprintf("ya29.fake-token-%d-of-the-machine", f.tokens)
	f.valid[f.token] = true
	tok, ttl := f.token, f.tokenTTL
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "expires_in": ttl, "token_type": "Bearer"})
}

// fail writes a google.rpc.Status error document.
func (f *fake) fail(w http.ResponseWriter, code int, status, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"code": code, "message": message, "status": status},
	})
}

func (f *fake) reply(w http.ResponseWriter, v any) {
	if f.date != nil {
		// A nil value keeps net/http from adding a Date of its own.
		w.Header()["Date"] = nil
		if *f.date != "" {
			w.Header().Set("Date", *f.date)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// validID is the documented secret id grammar: up to 255 letters, digits,
// `-` and `_`.
func validID(id string) bool {
	if id == "" || len(id) > 255 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (f *fake) resource(s *fakeSecret) map[string]any {
	m := map[string]any{
		"name":        "projects/" + f.number + "/secrets/" + s.id,
		"replication": map[string]any{"automatic": map[string]any{}},
		"createTime":  s.created.Format(time.RFC3339Nano),
		"etag":        s.etag,
	}
	if s.createTime != nil {
		m["createTime"] = *s.createTime
		if *s.createTime == "" {
			delete(m, "createTime")
		}
	}
	if len(s.annotations) > 0 {
		m["annotations"] = s.annotations
	}
	return m
}

func (f *fake) serveAPI(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	hook := f.before
	if hook != nil && strings.Contains(r.Method+" "+r.URL.Path, f.beforeCall) {
		f.before = nil
	} else {
		hook = nil
	}
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	call := r.Method + " " + r.URL.Path
	if r.URL.RawQuery != "" {
		call += "?" + r.URL.RawQuery
	}
	f.calls = append(f.calls, call)
	fail := func(code int, status, message string) {
		if f.echo {
			message = fmt.Sprintf("%s; the request was %s %s with Authorization %q and body %s",
				message, r.Method, r.URL, r.Header.Get("Authorization"), body)
		}
		f.fail(w, code, status, message)
	}
	if f.throttle > 0 {
		f.throttle--
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		fail(http.StatusTooManyRequests, "RESOURCE_EXHAUSTED", "Quota exceeded for quota metric 'Access requests'")
		return
	}
	if f.redirectTo != "" {
		http.Redirect(w, r, f.redirectTo, http.StatusFound)
		return
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); !ok || !f.valid[tok] {
		fail(http.StatusUnauthorized, "UNAUTHENTICATED", "Request had invalid authentication credentials.")
		return
	}
	if f.forbid {
		msg := "Permission 'secretmanager.secrets.list' denied for resource 'projects/" + f.project + "'"
		if f.forbidMessage != "" {
			msg = f.forbidMessage
		}
		fail(http.StatusForbidden, "PERMISSION_DENIED", msg)
		return
	}
	base := "/v1/projects/" + f.project + "/secrets"
	rest, ok := strings.CutPrefix(r.URL.Path, base)
	if !ok {
		fail(http.StatusNotFound, "NOT_FOUND", "no such project")
		return
	}
	switch {
	case rest == "" && r.Method == http.MethodPost:
		id := r.URL.Query().Get("secretId")
		if !validID(id) {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "invalid secret id")
			return
		}
		var in struct {
			Replication struct {
				Automatic *struct{} `json:"automatic"`
			} `json:"replication"`
			Annotations map[string]string `json:"annotations"`
		}
		if json.Unmarshal(body, &in) != nil || in.Replication.Automatic == nil {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "replication is required")
			return
		}
		if _, exists := f.secrets[id]; exists {
			fail(http.StatusConflict, "ALREADY_EXISTS", "Secret [projects/"+f.number+"/secrets/"+id+"] already exists.")
			return
		}
		s := f.newSecret(id, in.Annotations)
		f.secrets[id] = s
		f.reply(w, f.resource(s))
	case rest == "" && r.Method == http.MethodGet:
		f.list(w, r, fail)
	case strings.HasPrefix(rest, "/"):
		f.one(w, r, strings.TrimPrefix(rest, "/"), body, fail)
	default:
		fail(http.StatusNotFound, "NOT_FOUND", "no such method")
	}
}

func (f *fake) one(w http.ResponseWriter, r *http.Request, rest string, body []byte, fail func(int, string, string)) {
	id, verb, _ := strings.Cut(rest, "/")
	id, colon, _ := strings.Cut(id, ":")
	s := f.secrets[id]
	if s == nil {
		fail(http.StatusNotFound, "NOT_FOUND", "Secret [projects/"+f.number+"/secrets/"+id+"] not found or has no versions.")
		return
	}
	switch {
	case verb == "" && colon == "" && r.Method == http.MethodGet:
		f.reply(w, f.resource(s))
	case verb == "" && colon == "" && r.Method == http.MethodDelete:
		if f.failDelete != 0 {
			fail(f.failDelete, "INTERNAL", "could not delete the secret")
			return
		}
		delete(f.secrets, id)
		f.reply(w, map[string]any{})
	case verb == "" && colon == "" && r.Method == http.MethodPatch:
		if f.failPatch != 0 {
			fail(f.failPatch, "INTERNAL", "could not patch the secret")
			return
		}
		if r.URL.Query().Get("updateMask") != "annotations" {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "unsupported update mask")
			return
		}
		var in struct {
			Annotations map[string]string `json:"annotations"`
			Etag        string            `json:"etag"`
		}
		if json.Unmarshal(body, &in) != nil {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "bad body")
			return
		}
		if in.Etag != "" && in.Etag != s.etag {
			fail(http.StatusBadRequest, "FAILED_PRECONDITION", "The etag provided does not match the etag of the resource.")
			return
		}
		s.annotations, s.etag = in.Annotations, f.nextEtag()
		f.reply(w, f.resource(s))
	case verb == "" && colon == "addVersion" && r.Method == http.MethodPost:
		if f.failVersion != 0 {
			fail(f.failVersion, "INTERNAL", "could not add the version")
			return
		}
		var in struct {
			Payload struct {
				Data       string `json:"data"`
				DataCrc32c string `json:"dataCrc32c"`
			} `json:"payload"`
		}
		if json.Unmarshal(body, &in) != nil {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "bad body")
			return
		}
		v, err := base64.StdEncoding.DecodeString(in.Payload.Data)
		if err != nil || len(v) > 64<<10 {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "bad payload")
			return
		}
		if in.Payload.DataCrc32c != "" && in.Payload.DataCrc32c != checksum(v) {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "Checksum mismatch.")
			return
		}
		f.reply(w, f.version(s, f.appendVersion(s, v, "ENABLED")))
	case verb == "versions" && colon == "" && r.Method == http.MethodGet:
		f.versions(w, r, s, fail)
	case strings.HasPrefix(verb, "versions/") && strings.HasSuffix(verb, ":destroy") && r.Method == http.MethodPost:
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(verb, "versions/"), ":destroy"))
		if err != nil || n < 1 || n > len(s.versions) {
			fail(http.StatusNotFound, "NOT_FOUND", "Secret Version ["+r.URL.Path+"] not found.")
			return
		}
		if f.failDestroy != 0 {
			fail(f.failDestroy, "INTERNAL", "could not destroy the version")
			return
		}
		if s.states[n-1] == "DESTROYED" {
			fail(http.StatusBadRequest, "FAILED_PRECONDITION", "SecretVersion.state is already DESTROYED.")
			return
		}
		var in struct {
			Etag string `json:"etag"`
		}
		if json.Unmarshal(body, &in) != nil {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "bad body")
			return
		}
		if in.Etag != "" && in.Etag != s.vetags[n-1] {
			fail(http.StatusBadRequest, "FAILED_PRECONDITION", "The etag provided does not match the etag of the resource.")
			return
		}
		f.setState(s, n, "DESTROYED")
		f.reply(w, f.version(s, n))
	case strings.HasPrefix(verb, "versions/") && !strings.Contains(verb, ":") && r.Method == http.MethodGet:
		n, err := strconv.Atoi(strings.TrimPrefix(verb, "versions/"))
		if err != nil || n < 1 || n > len(s.versions) {
			fail(http.StatusNotFound, "NOT_FOUND", "Secret Version ["+r.URL.Path+"] not found.")
			return
		}
		f.reply(w, f.version(s, n))
	case verb == "versions/latest:access" && r.Method == http.MethodGet:
		if len(s.versions) == 0 {
			// The same status and words as a secret that is not there.
			fail(http.StatusNotFound, "NOT_FOUND", "Secret [projects/"+f.number+"/secrets/"+id+"] not found or has no versions.")
			return
		}
		if s.disabled {
			fail(http.StatusBadRequest, "FAILED_PRECONDITION", "Secret Version is in DISABLED state.")
			return
		}
		if s.states[len(s.states)-1] == "DESTROYED" {
			fail(http.StatusBadRequest, "FAILED_PRECONDITION", "Secret Version is in DESTROYED state.")
			return
		}
		v := s.versions[len(s.versions)-1]
		f.reply(w, map[string]any{
			"name":    fmt.Sprintf("projects/%s/secrets/%s/versions/%d", f.number, id, len(s.versions)),
			"payload": map[string]any{"data": base64.StdEncoding.EncodeToString(v), "dataCrc32c": checksum(v)},
		})
	default:
		fail(http.StatusNotFound, "NOT_FOUND", "no such method")
	}
}

// versions serves a page of the versions of s, newest first, as the API
// lists them. A page token is the offset of the next page. The filter is one
// of the two spellings the API takes for "not destroyed", or none; any other
// is refused, so a driver that sends a filter the fake does not model fails
// here rather than passing against a fake that ignored it.
func (f *fake) versions(w http.ResponseWriter, r *http.Request, s *fakeSecret, fail func(int, string, string)) {
	if f.failList != 0 {
		fail(f.failList, "INTERNAL", "could not list the versions")
		return
	}
	if f.raceVersion != nil {
		f.appendVersion(s, f.raceVersion, "ENABLED")
		f.raceVersion = nil
	}
	q := r.URL.Query()
	var keep func(state string) bool
	switch filter := q.Get("filter"); filter {
	case "":
		keep = func(string) bool { return true }
	case "state:ENABLED OR state:DISABLED", "NOT state:DESTROYED":
		keep = func(st string) bool { return st == "ENABLED" || st == "DISABLED" }
	default:
		fail(http.StatusBadRequest, "INVALID_ARGUMENT", "unsupported filter "+filter)
		return
	}
	var all []int
	for n := len(s.versions); n >= 1; n-- {
		if keep(s.states[n-1]) {
			all = append(all, n)
		}
	}
	size, err := strconv.Atoi(q.Get("pageSize"))
	if err != nil || size <= 0 {
		fail(http.StatusBadRequest, "INVALID_ARGUMENT", "pageSize")
		return
	}
	if f.pageSize > 0 {
		size = f.pageSize
	}
	from := 0
	if tok := q.Get("pageToken"); tok != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(tok, "offset-"))
		if err != nil || n < 0 || n > len(all) {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "bad page token")
			return
		}
		from = n
	}
	to := min(from+size, len(all))
	var page []map[string]any
	for _, n := range all[from:to] {
		page = append(page, f.version(s, n))
	}
	resp := map[string]any{"totalSize": len(all)}
	if len(page) > 0 {
		resp["versions"] = page
	}
	if to < len(all) {
		resp["nextPageToken"] = "offset-" + strconv.Itoa(to)
	}
	f.reply(w, resp)
}

// list serves a page. The filter is `name:"x"` alone, matched as the API does:
// a substring of the whole name, without regard to case. Secrets come newest
// first, and a page token is the offset of the next page.
func (f *fake) list(w http.ResponseWriter, r *http.Request, fail func(int, string, string)) {
	q := r.URL.Query()
	filter := q.Get("filter")
	sub, ok := strings.CutPrefix(filter, `name:"`)
	if !ok || !strings.HasSuffix(sub, `"`) {
		fail(http.StatusBadRequest, "INVALID_ARGUMENT", "unsupported filter "+filter)
		return
	}
	sub = strings.ToLower(strings.TrimSuffix(sub, `"`))
	var all []*fakeSecret
	for _, s := range f.secrets {
		if strings.Contains(strings.ToLower("projects/"+f.number+"/secrets/"+s.id), sub) {
			all = append(all, s)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seq > all[j].seq })
	size, err := strconv.Atoi(q.Get("pageSize"))
	if err != nil || size <= 0 {
		fail(http.StatusBadRequest, "INVALID_ARGUMENT", "pageSize")
		return
	}
	if f.pageSize > 0 {
		size = f.pageSize
	}
	from := 0
	if tok := q.Get("pageToken"); tok != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(tok, "offset-"))
		if err != nil || n < 0 || n > len(all) {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT", "bad page token")
			return
		}
		from = n
	}
	to := min(from+size, len(all))
	var page []map[string]any
	for _, s := range all[from:to] {
		page = append(page, f.resource(s))
	}
	resp := map[string]any{}
	if len(page) > 0 {
		resp["secrets"] = page
	}
	if to < len(all) {
		resp["nextPageToken"] = "offset-" + strconv.Itoa(to)
	}
	f.reply(w, resp)
}

// put plants a secret directly, as another program or the console would.
func (f *fake) put(id string, annotations map[string]string, value []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.newSecret(id, annotations)
	if value != nil {
		f.appendVersion(s, value, "ENABLED")
	}
	f.secrets[id] = s
}

// age sets the createTime of the secret id to created.
func (f *fake) age(id string, created time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets[id].created = created
}

// callsSince returns the calls recorded after the first n.
func (f *fake) callsSince(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls[n:]...)
}

// callCount is the number of calls recorded so far.
func (f *fake) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// enabledVersions returns the numbers of id's versions that are not
// destroyed, and whether a destroyed one still holds a payload.
func (f *fake) enabledVersions(id string) ([]int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.secrets[id]
	if s == nil {
		return nil, false
	}
	leaked := false
	for i, st := range s.states {
		if st == "DESTROYED" && s.versions[i] != nil {
			leaked = true
		}
	}
	return s.enabled(), leaked
}

// ids returns the ids the fake holds, sorted.
func (f *fake) ids() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id := range f.secrets {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// callsMatching counts the recorded calls that contain s.
func (f *fake) callsMatching(s string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, s) {
			n++
		}
	}
	return n
}

// revoke makes every token handed out so far invalid.
func (f *fake) revoke() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.valid = map[string]bool{}
}

// lockedSet runs fn under the fake's lock, for a test that changes its knobs
// while a driver may be calling it.
func (f *fake) lockedSet(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}
