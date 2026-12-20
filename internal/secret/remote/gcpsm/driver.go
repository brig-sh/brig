package gcpsm

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/secret/remote"
)

// The annotations brig keeps on a secret. An annotation key begins and ends
// with a letter or digit, and these share a prefix so brig's own are told
// from any other annotation on the secret, which an update keeps.
const (
	annFrom     = "brig-from"
	annExpires  = "brig-expires-at"
	annModified = "brig-modified"
	annPrefix   = "brig-"
)

// creating is how long a secret with no version is taken as a create still
// in progress, and read as not found rather than damaged. A create is two
// requests, so another live process's secret has no version between them,
// and renewal clears a journal that reads as damaged: read so, the journal
// another process was creating was deleted under it. A version normally
// follows within a second; two minutes covers a slow network and the
// cleanup delete's own bound (cleanupTimeout). An older one, or one that is
// missing or does not parse, is a create that stopped half way: damaged.
const creating = 2 * time.Minute

// clockLead is how far ahead of the answer's Date a createTime may be and
// still count as young. Both are the service's, so the host's clock does not
// matter: the Date is cut to the second, and the service's own machines can
// differ a little. One further ahead has no age that can be told, and reads as
// damaged: taken as young, a half-made secret could read as not found, with
// every create of it saying it exists, for as long as the clocks differ.
const clockLead = 30 * time.Second

// patchTries bounds how often an update writes its annotations. Each refusal
// means that another writer's patch landed, so more than a few are not
// expected; the annotations are best-effort and the value is already in.
const patchTries = 5

// cleanupTimeout bounds the delete that undoes a half-made create. It runs
// even when the caller's context has ended, since the caller is owed a
// store with nothing half-made in it.
const cleanupTimeout = 10 * time.Second

// secret is the part of the Secret resource the driver reads and writes.
type secret struct {
	Name        string            `json:"name,omitempty"`
	Replication *replication      `json:"replication,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	// Etag is the secret's etag, which a patch sends back so that it
	// applies only to the secret it was read from.
	Etag string `json:"etag,omitempty"`
}

type replication struct {
	Automatic struct{} `json:"automatic"`
}

// payload is a SecretPayload: the value in base64, and its CRC32C as a
// decimal string, which the API checks on the way in and returns on the way
// out.
type payload struct {
	Data       string `json:"data"`
	DataCrc32c string `json:"dataCrc32c,omitempty"`
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func checksum(v []byte) string {
	return strconv.FormatUint(uint64(crc32.Checksum(v, castagnoli)), 10)
}

// annotations renders meta and the time of this write.
func (d *Driver) annotations(meta remote.Meta) map[string]string {
	a := map[string]string{annModified: d.now().UTC().Format(time.RFC3339)}
	if meta.From != "" {
		a[annFrom] = meta.From
	}
	if meta.ExpiresAt != "" {
		a[annExpires] = meta.ExpiresAt
	}
	return a
}

// metaOf reads meta out of a secret's annotations, verbatim: the adapter
// checks what it prints.
func metaOf(a map[string]string) remote.Meta {
	return remote.Meta{From: a[annFrom], ExpiresAt: a[annExpires]}
}

// modifiedOf reads brig-modified, or returns the zero time when it is absent
// or not RFC 3339.
func modifiedOf(a map[string]string) time.Time {
	t, err := time.Parse(time.RFC3339, a[annModified])
	if err != nil {
		return time.Time{}
	}
	return t
}

// Get returns the payload of id's latest version and id's metadata. It is
// two calls; Read is one.
func (d *Driver) Get(ctx context.Context, id string) ([]byte, remote.Meta, error) {
	var s secret
	if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id)}, &s); err != nil {
		return nil, remote.Meta{}, err
	}
	value, err := d.Read(ctx, id)
	if err != nil {
		return nil, remote.Meta{}, err
	}
	return value, metaOf(s.Annotations), nil
}

var _ remote.Reader = (*Driver)(nil)

// Read returns the payload of id's latest version with one call, the access
// of the version. The secret itself is read only when the access answers
// 404, to tell a secret that is not there from one with no version.
func (d *Driver) Read(ctx context.Context, id string) ([]byte, error) {
	var v struct {
		Payload payload `json:"payload"`
	}
	err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id) + "/versions/latest:access"}, &v)
	var e *apiError
	if errors.As(err, &e) && e.code == http.StatusBadRequest && e.status == "FAILED_PRECONDITION" {
		// The latest version is disabled or destroyed. There is no value to
		// give, which the store calls absent.
		return nil, remote.ErrNotFound
	}
	if errors.Is(err, remote.ErrNotFound) {
		// The API answers 404 both for a secret that is not there and for
		// one that has no version, and only a get of the secret tells them
		// apart. One with no version is half a create: the process stopped
		// between the two requests, or the delete that undoes a failed
		// version failed too. Reported as absent, every create of it would
		// say it exists, and renewal would never clear such a journal and
		// fail every renewal after it; so it is damaged. One made less than
		// creating ago is another process's create still under way, and
		// reads as absent, as a secret not yet made does.
		var got struct {
			CreateTime string `json:"createTime"`
		}
		// The age is taken on the service's clock: on a host whose clock is
		// behind, another process's create would else read as damaged, and
		// renewal would delete its journal. The host's clock serves an answer
		// with no Date.
		now := d.now()
		if gerr := d.do(ctx, request{method: http.MethodGet, path: secretPath(id), date: &now}, &got); gerr != nil {
			return nil, gerr
		}
		if created, perr := time.Parse(time.RFC3339Nano, got.CreateTime); perr == nil {
			if age := now.Sub(created); age >= -clockLead && age < creating {
				return nil, remote.ErrNotFound
			}
		}
		return nil, remote.ErrDamaged
	}
	if err != nil {
		return nil, err
	}
	value, err := base64.StdEncoding.DecodeString(v.Payload.Data)
	if err != nil {
		return nil, errors.New("the payload of the latest version is not base64")
	}
	if v.Payload.DataCrc32c != "" && v.Payload.DataCrc32c != checksum(value) {
		return nil, errors.New("the payload of the latest version does not match its checksum")
	}
	return value, nil
}

// Put writes id as mode allows.
func (d *Driver) Put(ctx context.Context, id string, value []byte, meta remote.Meta, mode remote.Mode) error {
	switch mode {
	case remote.CreateOnly:
		return d.create(ctx, id, value, meta)
	case remote.UpdateOnly:
		return d.update(ctx, id, value, meta)
	}
	return fmt.Errorf("a Put needs a mode, and was given %v", mode)
}

// create makes the secret and its first version, and deletes the secret
// again when the version fails, so a failed create leaves no empty secret
// behind to make the next create report that the name exists.
func (d *Driver) create(ctx context.Context, id string, value []byte, meta remote.Meta) error {
	err := d.do(ctx, request{
		method: http.MethodPost,
		path:   "/secrets",
		query:  url.Values{"secretId": {id}},
		body:   secret{Replication: &replication{}, Annotations: d.annotations(meta)},
	}, nil)
	if err != nil {
		return err
	}
	if _, err := d.addVersion(ctx, id, value); err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if derr := d.Delete(cctx, id); derr != nil && !errors.Is(derr, remote.ErrNotFound) {
			return fmt.Errorf("%w; deleting the empty secret %s it left also failed: %v", err, id, derr)
		}
		return err
	}
	return nil
}

// update adds a version to a secret that is there, then cleans up: it
// replaces brig's annotations, keeping any other, and destroys every older
// version.
//
// Once the version is added the update has succeeded, whatever the cleanup
// does: the value is stored and is what a read returns. An error then would
// tell the caller that a write which landed did not: brig login revoked the
// token that was now the latest version, and renewal retried the update,
// adding a version each time and never reaching its write-back. So the
// cleanup is best-effort and its failure is not returned. The next update of
// the secret patches the annotations again and destroys every older version,
// so it retries whatever this one could not do.
//
// The destroy is what keeps a renewal from leaving its tokens behind: the
// broker writes every renewed credential back through an update, and each
// update added an enabled version and removed none, so a credential renewed
// hourly kept hundreds of superseded tokens readable to anyone who may
// access versions. A version is destroyed, not disabled: a disabled one can
// be enabled again, and a superseded token must not be recoverable.
func (d *Driver) update(ctx context.Context, id string, value []byte, meta remote.Meta) error {
	var s secret
	if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id)}, &s); err != nil {
		return err
	}
	version, err := d.addVersion(ctx, id, value)
	if err != nil {
		return err
	}
	ann := d.annotations(meta)
	// Best-effort, as the comment above says. The older versions go even
	// when the annotations failed: they hold superseded values either way.
	// The etag is the one the GET above read, so if the id was deleted and
	// created again since, the patch is refused rather than replacing the
	// new secret's annotations; that refusal is a cleanup failure too.
	d.patchAnnotations(ctx, id, ann, s, version)
	if version.number != "" {
		d.destroyOlder(ctx, id, version)
	}
	return nil
}

// withOthers is own, brig's annotations, with every annotation of a that is
// not brig's, which an update keeps.
func withOthers(own, a map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		if !strings.HasPrefix(k, annPrefix) {
			out[k] = v
		}
	}
	for k, v := range own {
		out[k] = v
	}
	return out
}

// patchAnnotations replaces brig's annotations on id with own, under the
// etag of s, the secret as the update read it. It is the update's
// best-effort cleanup and returns nothing.
//
// Adding a version does not change the secret's etag, and a patch does. So
// when two updates overlap, both read the same etag, the first patch lands
// and the second is refused as stale. Dropped, that refusal left the first
// writer's provenance on the second writer's value whenever the second
// writer's version was the newer, and renewal reads the expiry from that
// provenance. So a stale refusal reads the secret again and lists the newest
// version, and patches again with the fresh etag, for as long as the newest
// is still the version this update added and at most patchTries times in all:
// with three writers, an older one's second patch can land before the newest
// one's. The read comes first: a writer
// that adds a version after the list then patches with the etag this retry
// also holds, and one of the two patches is refused, so a newer writer's
// provenance is never replaced. When another version is newer, its writer's
// provenance is the right one, and nothing is patched.
func (d *Driver) patchAnnotations(ctx context.Context, id string, own map[string]string, s secret, version added) {
	for try := 1; ; try++ {
		err := d.patch(ctx, id, withOthers(own, s.Annotations), s.Etag)
		var e *apiError
		if !errors.As(err, &e) || e.code != http.StatusBadRequest || e.status != "FAILED_PRECONDITION" || try == patchTries {
			return
		}
		// A new value: a field the answer leaves out must not keep the old one.
		s = secret{}
		if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id)}, &s); err != nil {
			return
		}
		if !d.isNewest(ctx, id, version) {
			return
		}
	}
}

// patch sends one patch of id's annotations under etag.
func (d *Driver) patch(ctx context.Context, id string, ann map[string]string, etag string) error {
	return d.do(ctx, request{
		method: http.MethodPatch,
		path:   secretPath(id),
		query:  url.Values{"updateMask": {"annotations"}},
		body:   secret{Annotations: ann, Etag: etag},
	}, nil)
}

// isNewest reports whether v is the newest version of id. The list is
// newest first, so its first entry is the newest. The createTime must match
// too, as in destroyOlder: if the id was deleted and created again, its
// numbering starts again and a new version can carry v's number. A version
// with no number or no createTime is never the newest, since it cannot be
// told apart.
func (d *Driver) isNewest(ctx context.Context, id string, v added) bool {
	if v.number == "" || v.created.IsZero() {
		return false
	}
	var resp struct {
		Versions []struct {
			Name       string `json:"name"`
			CreateTime string `json:"createTime"`
		} `json:"versions"`
	}
	q := url.Values{"pageSize": {"1"}}
	if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id) + "/versions", query: q}, &resp); err != nil ||
		len(resp.Versions) == 0 {
		return false
	}
	n, ok := versionNumber(resp.Versions[0].Name)
	created, err := time.Parse(time.RFC3339Nano, resp.Versions[0].CreateTime)
	return ok && err == nil && n == v.number && created.Equal(v.created)
}

// added is the version an addVersion made: its number, "" when the answer
// did not name one, and its createTime, zero when the answer gave none that
// parses.
type added struct {
	number  string
	created time.Time
}

// addVersion adds value as the newest version of id, and returns it. The
// value is in whatever the answer names; with no number, no older version
// can be destroyed safely, since the new one could be among them.
func (d *Driver) addVersion(ctx context.Context, id string, value []byte) (added, error) {
	var v struct {
		Name       string `json:"name"`
		CreateTime string `json:"createTime"`
	}
	err := d.do(ctx, request{
		method: http.MethodPost,
		path:   secretPath(id) + ":addVersion",
		body: struct {
			Payload payload `json:"payload"`
		}{payload{Data: base64.StdEncoding.EncodeToString(value), DataCrc32c: checksum(value)}},
		value: value,
	}, &v)
	if err != nil {
		return added{}, err
	}
	n, _ := versionNumber(v.Name)
	created, _ := time.Parse(time.RFC3339Nano, v.CreateTime)
	return added{number: n, created: created}, nil
}

// versionNumber returns the number at the end of a version's resource name,
// projects/<project>/secrets/<id>/versions/<n>.
func versionNumber(name string) (string, bool) {
	i := strings.LastIndex(name, "/versions/")
	if i < 0 {
		return "", false
	}
	n := name[i+len("/versions/"):]
	if n == "" || len(n) > 20 {
		return "", false
	}
	for j := 0; j < len(n); j++ {
		if n[j] < '0' || n[j] > '9' {
			return "", false
		}
	}
	return n, true
}

// destroyOlder destroys every version of id older than keep that is not
// already destroyed. It lists the versions rather than destroying the one
// before keep, so a version a failed destroy left behind goes too.
//
// A version is older only if its number is below keep's and its createTime
// is not after keep's. The number alone is not enough: if the id is deleted
// and created again between this update's add and its list, numbering starts
// again at 1, and the new secret's only version would be "below" keep and
// destroyed. That version was created after keep, so the time leaves it
// alone. A version whose createTime is missing or does not parse is left
// alone, and so is every version when keep's own is. Each destroy sends the
// etag the list gave, so a version that changed since is not destroyed
// blind (see destroyVersion), and a version listed with no etag is left
// alone, since a destroy without one is unconditional.
//
// It never destroys a version newer than keep. Version numbers only grow, so
// a newer one is another writer's update that landed after this one's. Were
// it destroyed too, two updates that overlap would each destroy the other's
// version: every version gone, the secret reading as not found, and, when
// one of them was a renewal, the only valid refresh token lost. The newer
// writer destroys this one's version instead, and one value always stays. A
// number that cannot be compared with keep is left alone for the same
// reason.
//
// It is the update's best-effort cleanup, and returns only the versions it
// left, for a test. A list that fails destroys nothing, and a destroy that
// fails leaves its version; the next update lists again and destroys both.
func (d *Driver) destroyOlder(ctx context.Context, id string, keep added) (left []string) {
	kept, err := strconv.ParseUint(keep.number, 10, 64)
	if err != nil || keep.created.IsZero() {
		return nil
	}
	type version struct{ number, etag string }
	var older []version
	token := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page == maxPages {
			return nil
		}
		q := url.Values{
			// Destroyed versions stay in the list for good, so without the
			// filter every update fetched one more page per hundred renewals
			// and never fewer. A disabled version holds a value that can be
			// enabled again, so it is listed, and destroyed.
			"filter":   {"state:ENABLED OR state:DISABLED"},
			"pageSize": {strconv.Itoa(pageSize)},
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		var resp struct {
			Versions []struct {
				Name       string `json:"name"`
				State      string `json:"state"`
				Etag       string `json:"etag"`
				CreateTime string `json:"createTime"`
			} `json:"versions"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id) + "/versions", query: q}, &resp); err != nil {
			return nil
		}
		for _, v := range resp.Versions {
			n, ok := versionNumber(v.Name)
			if !ok || v.State == "DESTROYED" {
				continue
			}
			num, err := strconv.ParseUint(n, 10, 64)
			if err != nil || num >= kept {
				continue
			}
			created, err := time.Parse(time.RFC3339Nano, v.CreateTime)
			if err != nil || created.After(keep.created) || v.Etag == "" {
				// With no etag the destroy would be unconditional.
				continue
			}
			older = append(older, version{n, v.Etag})
		}
		if resp.NextPageToken == "" {
			break
		}
		if seen[resp.NextPageToken] {
			// The server returned a page token it had returned before, and
			// would page forever.
			return nil
		}
		seen[resp.NextPageToken] = true
		token = resp.NextPageToken
	}
	for _, v := range older {
		if !d.destroyVersion(ctx, id, v.number, v.etag) {
			left = append(left, v.number)
		}
	}
	return left
}

// destroyVersion destroys version n of id, if its etag is still etag, and
// reports whether it is destroyed now, by this call or by another writer's.
//
// Two updates that overlap can list the same older version, and both destroy
// it: the second is refused because the version is already destroyed, which
// is what it wanted. Any other refusal of the precondition, a stale etag,
// means the version changed since it was listed, so it is read again:
// destroyed by another writer is done, and anything else is left for the
// next update, which lists afresh.
func (d *Driver) destroyVersion(ctx context.Context, id, n, etag string) bool {
	path := secretPath(id) + "/versions/" + n
	body := struct {
		Etag string `json:"etag"`
	}{etag}
	err := d.do(ctx, request{method: http.MethodPost, path: path + ":destroy", body: body}, nil)
	var e *apiError
	switch {
	case err == nil || alreadyDestroyed(err):
		return true
	case !errors.As(err, &e) || e.code != http.StatusBadRequest || e.status != "FAILED_PRECONDITION":
		return false
	}
	var v struct {
		State string `json:"state"`
	}
	if d.do(ctx, request{method: http.MethodGet, path: path}, &v) != nil {
		return false
	}
	return v.State == "DESTROYED"
}

// alreadyDestroyed reports whether err is Secret Manager's refusal to destroy
// a version that is destroyed already: 400 FAILED_PRECONDITION, with the
// message "SecretVersion.state is already DESTROYED.". The text is the
// service's and not brig's, so only its distinctive part is matched, without
// regard to case.
func alreadyDestroyed(err error) bool {
	var e *apiError
	return errors.As(err, &e) && e.code == http.StatusBadRequest && e.status == "FAILED_PRECONDITION" &&
		strings.Contains(strings.ToLower(e.message), "already destroyed")
}

// Delete deletes id and every version of it.
func (d *Driver) Delete(ctx context.Context, id string) error {
	return d.do(ctx, request{method: http.MethodDelete, path: secretPath(id)}, nil)
}

var _ remote.Checker = (*Driver)(nil)

// Check lists at most one secret whose name holds prefix, and reads no value.
// It is brig doctor's call. Opening the store fetches the machine's token
// alone, and the three refusals that stop every command, a service account
// with no role, a VM without the cloud-platform scope and a project with
// the API disabled, are each a 403 that only a call to the API returns. The
// 403 comes back as the PermissionError every other call returns.
func (d *Driver) Check(ctx context.Context, prefix string) error {
	return d.do(ctx, request{
		method: http.MethodGet,
		path:   "/secrets",
		query:  url.Values{"filter": {`name:"` + prefix + `"`}, "pageSize": {"1"}},
	}, nil)
}

// List returns every secret whose id begins with prefix, with its metadata
// and the time brig last wrote it, and reads no value.
func (d *Driver) List(ctx context.Context, prefix string) ([]remote.Entry, error) {
	var out []remote.Entry
	token := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("listing stopped after %d pages", maxPages)
		}
		q := url.Values{
			// Quoted, so a prefix is one value to the filter and a `-` in it
			// is not read as a negation.
			"filter":   {`name:"` + prefix + `"`},
			"pageSize": {strconv.Itoa(pageSize)},
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		var resp struct {
			Secrets       []secret `json:"secrets"`
			NextPageToken string   `json:"nextPageToken"`
		}
		if err := d.do(ctx, request{method: http.MethodGet, path: "/secrets", query: q}, &resp); err != nil {
			return nil, err
		}
		for _, s := range resp.Secrets {
			// The name is projects/<project id or number>/secrets/<id>.
			i := strings.LastIndex(s.Name, "/secrets/")
			if i < 0 {
				continue
			}
			id := s.Name[i+len("/secrets/"):]
			// The filter matches a substring of the whole name, in any case,
			// so what it returns is checked here.
			if !strings.HasPrefix(id, prefix) {
				continue
			}
			out = append(out, remote.Entry{ID: id, Modified: modifiedOf(s.Annotations), Meta: metaOf(s.Annotations)})
		}
		if resp.NextPageToken == "" {
			return out, nil
		}
		if seen[resp.NextPageToken] {
			return nil, errors.New("listing stopped: the server returned a page token it had returned before")
		}
		seen[resp.NextPageToken] = true
		token = resp.NextPageToken
	}
}
