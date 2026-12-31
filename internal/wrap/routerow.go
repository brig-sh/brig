package wrap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// RouteRow is a PlanRoute in the form a deployment approves: the row of the
// run plan with every key present. A deployment hashes the same bytes, so the
// keys, their order and what an empty one looks like are a format, and a
// change to any of them is a change on both sides. The fields are declared in
// the order the keys sort in, since encoding/json writes them as declared.
//
// A PlanRoute says one thing that has no key here: Granted. Such a row reads
// like a route with no credential, so RowRefusal takes no granted route.
//
// The other keys are not the whole route: how the credential is sent (inject),
// the request rules and the values of guest.env are in RouteDigest alone.
// Without it, an edit to one of those would keep the approval of the route as
// it was before.
type RouteRow struct {
	GitInsteadOf []string `json:"gitInsteadOf"`
	GuestEnv     []string `json:"guestEnv"`
	Mode         string   `json:"mode"`
	Name         string   `json:"name"`
	Policy       string   `json:"policy"`
	Preset       string   `json:"preset"`
	// RouteDigest is the digest of the whole route. See routeDigest. Only
	// Brig computes it, and a deployment takes it as it is.
	RouteDigest string   `json:"routeDigest"`
	Secrets     []string `json:"secrets"`
	Services    []string `json:"services"`
	Upstream    string   `json:"upstream"`
	Vends       bool     `json:"vends"`
}

// Row is r as a RouteRow, with the digest of the route r is of, which r does
// not hold: it is an argument so that no row is built without one. A list
// keeps the order the plan has it in.
func (r PlanRoute) Row(routeDigest string) RouteRow {
	list := func(in []string) []string { return append([]string{}, in...) }
	return RouteRow{
		GitInsteadOf: list(r.GitInsteadOf),
		GuestEnv:     list(r.GuestEnv),
		Mode:         r.Mode,
		Name:         r.Name,
		Policy:       r.Policy,
		Preset:       r.Preset,
		RouteDigest:  routeDigest,
		Secrets:      list(r.Secrets),
		Services:     list(r.Services),
		Upstream:     r.Upstream,
		Vends:        r.Vends,
	}
}

// Canonical is the canonical JSON of r: sorted keys, no whitespace, and <, >
// and & as they are.
func (r RouteRow) Canonical() []byte { return canonicalJSON(r) }

// Digest is "sha256:" and the hex SHA-256 of the canonical JSON of r.
func (r RouteRow) Digest() string { return canonicalSHA256(r) }

// routeDigest is the digest of the whole of r, a route as its preset filled it
// in. A route names its secrets and holds no value of one, and nothing in it
// is read from the host or the store, so all of it is hashed.
func routeDigest(r v1alpha1.Route) string { return canonicalSHA256(r) }

// canonicalJSON is v as encoding/json writes it, with <, > and & as they are
// and no newline at the end.
func canonicalJSON(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// Rows and routes are structs of plain values, which always encode.
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func canonicalSHA256(v any) string {
	sum := sha256.Sum256(canonicalJSON(v))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// RowRefusal is why a relaxation can never apply r, an expanded route, or "".
// It is asked before a route is filed for approval and again when a run
// applies one, so a digest that is listed all the same applies nothing.
func RowRefusal(r v1alpha1.Route) string {
	switch {
	case r.Vends():
		return "it vends cloud keys, which carry their own expiry and would outlive the relaxation"
	case r.Credential.Granted():
		return "its credential is granted at run time, which the row a deployment approves does not say"
	case r.Passthrough:
		return "it is a passthrough route, which a repository may not declare"
	case !r.Mode.AtBrigInternal():
		// The broker refuses a deadline on it, and with it the registration.
		return "it is mode " + printable(string(r.Mode)) + ", and the credential broker cannot end such a route"
	}
	return ""
}
