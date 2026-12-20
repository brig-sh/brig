// Package remote is a secret store that lives in a remote secret service,
// such as a cloud provider's secret manager, for a host that has no keyring.
//
// A Linux server has no D-Bus session bus and so no Secret Service, and the
// directory store in internal/secret is read-only. This package is the seam
// for a third kind of store. It is in two halves. A Driver speaks to one
// provider and knows nothing of Brig: five calls over ids, values and two
// metadata strings. Store implements Brig's Store, Annotator and
// ContextStore once, over any Driver, and holds every Brig rule, so each
// provider gets them the same way and a driver cannot get one wrong:
//
//   - The name codec. A secret name, or the name of its renewal journal, maps
//     one to one to an id of lowercase ASCII letters, digits and `-`, at most
//     MaxID bytes, under a caller-given prefix (codec.go). A name that does
//     not fit is refused, never truncated: two names truncated to one id would
//     read each other's value.
//   - The value cap, MaxValue, checked before the driver is called.
//   - Create never overwrites and Update never creates, as the Store contract
//     says.
//   - The provenance format: two short strings in Meta (meta.go).
//   - A bound on every call: the context WithContext binds, or DefaultTimeout.
//   - The errors: a driver's not-found and exists become ErrNotFound and
//     ErrExists, so the messages of `brig secret` keep working, and no error
//     carries a value out (errors.go).
//
// Read returns the provider's current value. Nothing is cached, on disk or in
// memory beyond the call: a copy kept here would be a second place a
// credential lives, and one a rotation at the provider would not reach.
//
// Providers differ in two ways the adapter does not hide and does nothing
// clever about:
//
//   - On a provider whose write is an upsert, a driver's create-only write is
//     a read followed by a write. It is not atomic: two writers that create
//     the same name at once can both succeed, and the later value wins.
//   - On a provider that deletes softly, a deleted id can stay reserved until
//     it is purged. The driver must either purge it, so a later create of the
//     same name works, or return an error that says the id is waiting to be
//     purged. It must not report that the secret exists.
//
// BRIG_SECRET_STORE selects this store, through keyring.Select, for
// secret.Open, internal/secret/login and internal/secret/hostrecord at once;
// unset, they use the system keyring exactly as before. The drivers are in
// packages of their own, gcpsm for Google Cloud Secret Manager, each of which
// registers with keyring.Select. The in-memory driver in remotetest models
// the strictest provider, for tests, and remotetest's RunDriverConformance is
// the suite a real driver must pass.
//
// The package is host-side storage. It imports the standard library and the
// keyring types alone (see arch_test.go), so linking it gives a run nothing
// new to reach.
package remote

import (
	"context"
	"time"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// The errors a driver returns, the keyring's own. A driver may wrap them;
// the adapter matches with errors.Is and returns the bare keyring error, so
// what a user reads is Brig's message and not the provider's.
var (
	// ErrNotFound is a Get, Delete or update-only Put of an id that is not
	// there.
	ErrNotFound = keyring.ErrNotFound
	// ErrExists is a create-only Put of an id that is there.
	ErrExists = keyring.ErrExists
	// ErrUnsupported is a provider that cannot serve as a store at all, such
	// as one with no secret service enabled. The adapter keeps the driver's
	// message beside it, checked for values.
	ErrUnsupported = keyring.ErrUnsupported
)

// MaxID is the longest provider id, in bytes. The strictest provider takes
// at most 127 characters, from letters, digits and `-`, and compares ids
// without regard to case.
const MaxID = 127

// MaxValue is the largest value the adapter stores, in bytes. The strictest
// provider takes about 25 KB (25 000 bytes) per value. A cap a little under
// that refuses a large value here, with Brig's message, rather than at the
// provider with one of its own, after a round trip.
const MaxValue = 24 << 10

// DefaultTimeout bounds every driver call when no context is bound with
// WithContext. A call to a remote service can hang on the network, and a
// `brig secret` with no deadline would then hang with it.
const DefaultTimeout = 30 * time.Second

// Mode is what a Put may do to the id it names.
type Mode int

const (
	// CreateOnly writes an id that is not there, and returns ErrExists for
	// one that is.
	CreateOnly Mode = iota + 1
	// UpdateOnly replaces the value of an id that is there, and returns
	// ErrNotFound for one that is not.
	UpdateOnly
)

// String names the mode, for a driver's messages.
func (m Mode) String() string {
	switch m {
	case CreateOnly:
		return "create-only"
	case UpdateOnly:
		return "update-only"
	}
	return "invalid mode"
}

// Meta is the metadata a driver keeps beside a value: Brig's provenance, as
// two short strings. A provider keeps them as labels, tags or annotations,
// whichever takes the format in meta.go. A driver stores both verbatim and
// returns them verbatim, and an empty field is absent: it stores nothing for
// it and reads it back as empty.
type Meta struct {
	// From is the source locator: at most 256 bytes of ASCII letters,
	// digits, space and `-_.:/~`. Empty when there is none.
	From string
	// ExpiresAt is the expiry in epoch milliseconds, in decimal digits.
	// Empty when there is none.
	ExpiresAt string
}

// IsZero reports whether m carries nothing.
func (m Meta) IsZero() bool { return m == Meta{} }

// Entry is one id a List found, with no value.
type Entry struct {
	// ID is the provider id, as the provider spells it.
	ID string
	// Modified is when the value last changed, or the zero time when the
	// provider does not say.
	Modified time.Time
	// Meta is the id's metadata. A List that cannot read it without reading
	// the value returns it empty, and provenance then reads as absent.
	Meta Meta
}

// Driver speaks to one remote secret service. It holds no Brig rule: no name
// grammar, no cap, no provenance format. The adapter applies those before a
// call and after it.
//
// Every call takes a context and returns promptly once it ends, with an
// error that errors.Is matches against the context's error. A driver never
// puts a value in an error, and never logs one. The adapter also withholds
// an error that carries the value it wrote, but it cannot recognise every
// encoding, and it cannot know a value it was never given.
type Driver interface {
	// Kind names the provider, for reporting.
	Kind() string
	// Get returns the current value of id and its metadata, or ErrNotFound.
	Get(ctx context.Context, id string) (value []byte, meta Meta, err error)
	// Put writes the value of id and its metadata, as mode allows:
	// CreateOnly returns ErrExists for an id that is there, and UpdateOnly
	// returns ErrNotFound for one that is not. An update replaces the
	// metadata too, an empty field included.
	Put(ctx context.Context, id string, value []byte, meta Meta, mode Mode) error
	// Delete removes id, or returns ErrNotFound.
	Delete(ctx context.Context, id string) error
	// List returns every id that starts with prefix, in any order, and never
	// a value.
	List(ctx context.Context, prefix string) ([]Entry, error)
}
