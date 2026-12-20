package keyring

import (
	"errors"
	"fmt"
	"slices"
)

// The choice of store is one setting, read here and nowhere else, so it moves
// the secrets of brig secret, the login tokens and the host records together.
// Each of the three opens its store through Open with its own Config, and
// Open decides for all of them.
//
// There is no fallback in either direction. With BRIG_SECRET_STORE unset, or
// set to keyring, Open is the system keyring, exactly as it was before the
// setting existed, and nothing remote is tried. With it naming a remote
// store, a failure to configure or reach that store is an error that names
// the setting, and the system keyring is never opened: a secret written to
// the keyring of a server because its cloud store was down would sit on that
// server's disk, which is what choosing the remote store was meant to avoid,
// and would be missing from the store the next host reads.
//
// The settings are read from the environment of the brig process. They hold
// no credential, and nothing here forwards them into a guest.
const (
	// EnvStore picks the store.
	EnvStore = "BRIG_SECRET_STORE"
	// EnvProject is the Google Cloud project of the gcp-secret-manager
	// store. It is required with that store.
	EnvProject = "BRIG_SECRET_STORE_GCP_PROJECT"
	// EnvPrefix begins every id brig writes to a remote store. It is
	// required with a remote store, and has no default: see Select.
	EnvPrefix = "BRIG_SECRET_STORE_PREFIX"
)

// The values of EnvStore.
const (
	// StoreKeyring is the system keyring, the default.
	StoreKeyring = "keyring"
	// StoreGCP is Google Cloud Secret Manager, reached with the identity of
	// the machine brig runs on.
	StoreGCP = "gcp-secret-manager"
)

// maxPrefix bounds EnvPrefix. A remote id is at most 127 bytes, and a login
// or host record name is 65, so a longer prefix would leave a remote store
// unable to hold either.
const maxPrefix = 40

// The segments of brig's three services in a remote store. A remote store has
// no service attribute, so each service's ids begin with a segment of their
// own after the prefix: the same name under two services is two ids, and
// `brig secret` can neither list nor read a login token. Each segment ends
// before a `-`, so no service's ids begin with another's.
const (
	// SegmentSecrets is the segment of the secrets brig secret keeps.
	SegmentSecrets = "s"
	// SegmentLogin is the segment of the login tokens.
	SegmentLogin = "l"
	// SegmentHost is the segment of the host records.
	SegmentHost = "h"
)

// Remote is what Select hands a remote store's opener.
type Remote struct {
	// Project is the value of EnvProject.
	Project string
	// IDPrefix begins every id of the service being opened: the configured
	// prefix, `-`, the service's segment, `-`.
	IDPrefix string
	// Getenv reads the environment Select read the settings from, so an
	// opener that refuses a variable is tested as Select is.
	Getenv func(string) string
}

// RemoteOpener opens a remote store. It may reach the provider to check that
// the store can be used, so a host that cannot use it learns so when the
// store is opened rather than half-way through a command.
type RemoteOpener func(r Remote) (Store, error)

// remotes are the remote stores this binary was built with, by the value of
// EnvStore that picks each. The driver of a remote store links net/http, and
// this package is linked by code that must not (internal/brigfile loads a
// file and fetches nothing), so a driver registers itself here from its own
// package, which the binaries that open a store import. Registration happens
// in init, so the map is only read once main runs.
var remotes = map[string]RemoteOpener{}

// RegisterRemote makes the remote store named kind available to Select. It
// is called from a driver's init, once per kind.
func RegisterRemote(kind string, open RemoteOpener) {
	if _, dup := remotes[kind]; dup {
		panic("keyring: a second remote store registered as " + kind)
	}
	remotes[kind] = open
}

// SettingError is a failure of the store that EnvStore names: a setting that
// is missing or wrong, or a remote store that cannot be reached or used. It
// never matches ErrUnsupported, nor any other of the errors a caller reads as
// an answer about a value (see answers). Callers read ErrUnsupported as "this
// host has no store" and carry on without one, and here the host has a
// store, chosen on purpose, that failed.
type SettingError struct{ Err error }

func (e *SettingError) Error() string { return e.Err.Error() }

// Unwrap hides an error that matches one of answers. An opener's error can
// wrap one: a provider that cannot serve as a store wraps ErrUnsupported, as
// the remote adapter's errors do. Unwrapped, that SettingError read as a host
// with no store, and a caller that saw it went on without one, or deleted
// and stopped what the store's record would have kept.
func (e *SettingError) Unwrap() error {
	for _, a := range answers {
		if errors.Is(e.Err, a) {
			return nil
		}
	}
	return e.Err
}

// answers are the errors callers read as the store's answer: no store, no
// value, a damaged value, a name taken, a store that takes no write. None of
// them is a store that failed to open.
var answers = []error{ErrUnsupported, ErrNotFound, ErrDamaged, ErrExists, ErrReadOnly}

func settingErr(format string, a ...any) error {
	return &SettingError{Err: fmt.Errorf(format, a...)}
}

// Select returns the store c names under the settings getenv reads: system(c)
// when EnvStore is unset or keyring, and the remote store it names otherwise.
// Open is Select over the process environment and the platform keyring; a
// test passes its own, to prove which one is opened.
func Select(c Config, getenv func(string) string, system func(Config) (Store, error)) (Store, error) {
	kind := getenv(EnvStore)
	switch kind {
	case "", StoreKeyring:
		return system(c)
	case StoreGCP:
	default:
		return nil, settingErr("%s is %q, which is not a secret store: it is %s (the default) or %s",
			EnvStore, kind, StoreKeyring, StoreGCP)
	}
	project := getenv(EnvProject)
	if project == "" {
		return nil, settingErr("%s=%s needs %s, the Google Cloud project that holds the secrets", EnvStore, kind, EnvProject)
	}
	// There is no default prefix. A host record and a login have the same
	// name on every host, so two hosts under one prefix in one project share
	// their ids: the second host's login found the first's host record,
	// and Save, which updates on exists, silently replaced its host key,
	// machine id, reporting key and login. Nor is a prefix derived from the
	// machine, which would change under a host that is rebuilt or renamed:
	// each host names its own.
	prefix := getenv(EnvPrefix)
	if prefix == "" {
		return nil, settingErr("%s=%s needs %s, and it has no default: each host must have a prefix of its own, "+
			"because hosts that share one share a host record and a login", EnvStore, kind, EnvPrefix)
	}
	if err := validPrefix(prefix); err != nil {
		return nil, settingErr("%s is %q: %v", EnvPrefix, prefix, err)
	}
	if !validSegment(c.Segment) {
		// A caller under internal/secret that forgot its segment would share
		// the ids of whichever service had none, so it is refused outright.
		return nil, settingErr("%s=%s cannot open the store of %s: it has no id segment", EnvStore, kind, c.Service)
	}
	open, ok := remotes[kind]
	if !ok {
		return nil, settingErr("%s=%s, and this brig binary was built without that store", EnvStore, kind)
	}
	s, err := open(Remote{Project: project, IDPrefix: prefix + "-" + c.Segment + "-", Getenv: getenv})
	if err != nil {
		return nil, settingErr("%s=%s with %s=%q: %w", EnvStore, kind, EnvProject, project, err)
	}
	return s, nil
}

// validPrefix checks EnvPrefix: lower-case letters and digits, from a letter.
//
// It holds no `-`, and that is what keeps two stores apart. Select puts a `-`
// after the prefix, so the first `-` of an id ends its prefix. Were a `-`
// allowed inside one, the stores of two hosts that share a project could
// nest: under the prefix "brig" a secret's ids begin "brig-s-", and under the
// prefix "brig-s" they begin "brig-s-s-", which begins with the first. The
// first store would then list, read and overwrite the second's secrets as
// its own, and different names would map to one id.
func validPrefix(p string) error {
	if len(p) > maxPrefix {
		return fmt.Errorf("it is %d bytes, and a prefix is at most %d", len(p), maxPrefix)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return fmt.Errorf("a prefix holds lower-case letters and digits, and starts with a letter. " +
				"It holds no -: brig adds one after it, and that is what keeps the ids of two prefixes apart")
		}
	}
	return nil
}

// validSegment reports whether s is one of the Segment constants.
func validSegment(s string) bool {
	return slices.Contains([]string{SegmentSecrets, SegmentLogin, SegmentHost}, s)
}
