package gcpsm

import (
	"context"
	"fmt"
	"os"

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

// trustStoreVars are the variables the Go runtime reads for the system's
// trust store on Linux.
var trustStoreVars = []string{"SSL_CERT_FILE", "SSL_CERT_DIR"}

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
// It refuses to open when SSL_CERT_FILE or SSL_CERT_DIR is set. The driver
// sends the machine's token and every value to the API, and a trust store
// from the environment would let whoever set it read both in transit. It is
// a refusal rather than the variable ignored because on Linux the Go runtime
// reads both itself when it loads the system roots, and the driver cannot
// stop that short of loading the roots itself.
func open(r keyring.Remote) (keyring.Store, error) {
	getenv := r.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, v := range trustStoreVars {
		if getenv(v) != "" {
			return nil, fmt.Errorf("%s is set, and the %s store sends the machine's token only over the system's own "+
				"trust store, so it does not open with one from the environment; unset %s for brig", v, Kind, v)
		}
	}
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
