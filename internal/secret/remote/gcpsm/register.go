package gcpsm

import (
	"context"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
	"github.com/brig-sh/brig/internal/secret/remote"
)

// The driver registers itself with the keyring's Select under
// BRIG_SECRET_STORE=gcp-secret-manager. Select reads the settings and
// decides; this only builds the store it asked for. A binary that opens a
// secret store imports this package for the registration, because
// internal/secret itself must not link net/http: internal/brigfile links it,
// and loading a Brigfile fetches nothing.
func init() { keyring.RegisterRemote(keyring.StoreGCP, open) }

// newDriver is New, and a test's driver pointed at its own servers.
var newDriver = New

// open returns the store of one service over the driver, once the machine's
// identity has answered: a host that is not a Google Cloud VM, or whose VM
// has no service account, learns so when the store opens and before a
// command reads stdin or touches the network for anything else. The token is
// kept, so the first call does not fetch it again.
//
// Opening makes no call to the API: whether the identity may use Secret
// Manager is learnt at the first call. brig doctor asks with Driver.Check,
// through the store's Check; an ordinary command does not pay for it.
//
// SSL_CERT_FILE and SSL_CERT_DIR are honoured, so the store can be used where
// a deployment sets its own trust store. The driver verifies Google's
// certificates against the roots Go loads, and on Linux Go reads both
// variables when it loads them. The cost is plain: whoever can set either in
// the environment of a brig process that uses this store can intercept its
// calls to Secret Manager, and read every secret and the access token in
// transit (docs/security.md).
func open(r keyring.Remote) (keyring.Store, error) {
	d, err := newDriver(r.Project)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
	defer cancel()
	if _, err := d.Token(ctx); err != nil {
		return nil, err
	}
	return remote.New(d, r.IDPrefix)
}
