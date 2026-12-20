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
	if err := d.addVersion(ctx, id, value); err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if derr := d.Delete(cctx, id); derr != nil && !errors.Is(derr, remote.ErrNotFound) {
			return fmt.Errorf("%w; deleting the empty secret %s it left also failed: %v", err, id, derr)
		}
		return err
	}
	return nil
}

// update adds a version to a secret that is there, then replaces brig's
// annotations and keeps any other.
func (d *Driver) update(ctx context.Context, id string, value []byte, meta remote.Meta) error {
	var s secret
	if err := d.do(ctx, request{method: http.MethodGet, path: secretPath(id)}, &s); err != nil {
		return err
	}
	if err := d.addVersion(ctx, id, value); err != nil {
		return err
	}
	ann := d.annotations(meta)
	for k, v := range s.Annotations {
		if !strings.HasPrefix(k, annPrefix) {
			ann[k] = v
		}
	}
	return d.do(ctx, request{
		method: http.MethodPatch,
		path:   secretPath(id),
		query:  url.Values{"updateMask": {"annotations"}},
		body:   secret{Annotations: ann},
	}, nil)
}

func (d *Driver) addVersion(ctx context.Context, id string, value []byte) error {
	return d.do(ctx, request{
		method: http.MethodPost,
		path:   secretPath(id) + ":addVersion",
		body: struct {
			Payload payload `json:"payload"`
		}{payload{Data: base64.StdEncoding.EncodeToString(value), DataCrc32c: checksum(value)}},
		value: value,
	}, nil)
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
