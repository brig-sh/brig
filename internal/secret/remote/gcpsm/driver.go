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

// cleanupTimeout bounds the delete that undoes a half-made create. It runs
// even when the caller's context has ended, since the caller is owed a
// store with nothing half-made in it.
const cleanupTimeout = 10 * time.Second

// secret is the part of the Secret resource the driver reads and writes.
type secret struct {
	Name        string            `json:"name,omitempty"`
	Replication *replication      `json:"replication,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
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

// Get returns the payload of id's latest version and id's metadata.
func (d *Driver) Get(ctx context.Context, id string) ([]byte, remote.Meta, error) {
	var s secret
	if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id)}, &s); err != nil {
		return nil, remote.Meta{}, err
	}
	var v struct {
		Payload payload `json:"payload"`
	}
	err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id) + "/versions/latest:access"}, &v)
	var e *apiError
	if errors.As(err, &e) && e.code == http.StatusBadRequest && e.status == "FAILED_PRECONDITION" {
		// The latest version is disabled or destroyed. There is no value to
		// give, which the store calls absent.
		return nil, remote.Meta{}, remote.ErrNotFound
	}
	if err != nil {
		return nil, remote.Meta{}, err
	}
	value, err := base64.StdEncoding.DecodeString(v.Payload.Data)
	if err != nil {
		return nil, remote.Meta{}, errors.New("the payload of the latest version is not base64")
	}
	if v.Payload.DataCrc32c != "" && v.Payload.DataCrc32c != checksum(value) {
		return nil, remote.Meta{}, errors.New("the payload of the latest version does not match its checksum")
	}
	return value, metaOf(s.Annotations), nil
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

// update adds a version to a secret that is there, replaces brig's
// annotations and keeps any other, then destroys every other version.
//
// The destroy is what keeps a renewal from leaving its tokens behind: the
// broker writes every renewed credential back through an update, and each
// update added an enabled version and removed none, so a credential renewed
// hourly kept hundreds of superseded tokens readable to anyone who may
// access versions. A version is destroyed, not disabled: a disabled one can
// be enabled again, and a superseded token must not be recoverable.
//
// The destroy runs once the new version is in, and its failure does not
// undo that: the error says the new value is stored and which older version
// is still there. The next update lists the versions again and destroys
// whatever is left, so a destroy that failed is retried then.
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
	for k, v := range s.Annotations {
		if !strings.HasPrefix(k, annPrefix) {
			ann[k] = v
		}
	}
	err = d.do(ctx, request{
		method: http.MethodPatch,
		path:   secretPath(id),
		query:  url.Values{"updateMask": {"annotations"}},
		body:   secret{Annotations: ann},
	}, nil)
	// The older versions go even when the annotations failed: the new
	// value is in either way, and the old ones hold superseded values.
	derr := d.destroyOlder(ctx, id, version)
	if err != nil {
		return err
	}
	return derr
}

// addVersion adds value as the newest version of id, and returns the new
// version's number.
func (d *Driver) addVersion(ctx context.Context, id string, value []byte) (string, error) {
	var v struct {
		Name string `json:"name"`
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
		return "", err
	}
	n, ok := versionNumber(v.Name)
	if !ok {
		// The value is in, and which version holds it is not known, so no
		// version can be destroyed safely: the new one could be among them.
		return "", fmt.Errorf("the new value of %s is stored, and Secret Manager did not name its version, "+
			"so no older version was destroyed", id)
	}
	return n, nil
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
// It never destroys a version newer than keep. Version numbers only grow, so
// a newer one is another writer's update that landed after this one's. Were
// it destroyed too, two updates that overlap would each destroy the other's
// version: every version gone, the secret reading as not found, and, when
// one of them was a renewal, the only valid refresh token lost. The newer
// writer destroys this one's version instead, and one value always stays. A
// number that cannot be compared with keep is left alone for the same
// reason. A failure
// tries the rest, and returns an error that says the new value is stored
// and names the versions still there by number, never by value.
func (d *Driver) destroyOlder(ctx context.Context, id, keep string) error {
	kept, err := strconv.ParseUint(keep, 10, 64)
	if err != nil {
		return fmt.Errorf("the new value of %s is stored, and its older versions were not destroyed: "+
			"the new version's number %q is not a number", id, keep)
	}
	var older []string
	token := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page == maxPages {
			return fmt.Errorf("the new value of %s is stored, and listing its older versions to destroy them "+
				"stopped after %d pages", id, maxPages)
		}
		q := url.Values{"pageSize": {strconv.Itoa(pageSize)}}
		if token != "" {
			q.Set("pageToken", token)
		}
		var resp struct {
			Versions []struct {
				Name  string `json:"name"`
				State string `json:"state"`
			} `json:"versions"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id) + "/versions", query: q}, &resp); err != nil {
			// %v, not %w: the update stored its value, and a not-found
			// here must not read as an update of a secret that is not there.
			return fmt.Errorf("the new value of %s is stored, and its older versions could not be listed "+
				"to destroy them: %v", id, err)
		}
		for _, v := range resp.Versions {
			n, ok := versionNumber(v.Name)
			if !ok || v.State == "DESTROYED" {
				continue
			}
			if num, err := strconv.ParseUint(n, 10, 64); err == nil && num < kept {
				older = append(older, n)
			}
		}
		if resp.NextPageToken == "" {
			break
		}
		if seen[resp.NextPageToken] {
			return fmt.Errorf("the new value of %s is stored, and listing its older versions to destroy them "+
				"stopped: the server returned a page token it had returned before", id)
		}
		seen[resp.NextPageToken] = true
		token = resp.NextPageToken
	}
	var failed []string
	var first error
	for _, n := range older {
		err := d.do(ctx, request{
			method: http.MethodPost,
			path:   secretPath(id) + "/versions/" + n + ":destroy",
			body:   struct{}{},
		}, nil)
		if err != nil {
			failed = append(failed, n)
			if first == nil {
				first = err
			}
		}
	}
	if len(failed) == 0 {
		return nil
	}
	word := "version"
	if len(failed) > 1 {
		word = "versions"
	}
	return fmt.Errorf("the new value of %s is stored, and its older %s %s could not be destroyed, "+
		"so the next update tries again: %v", id, word, strings.Join(failed, ", "), first)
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
