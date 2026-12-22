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
// The row is not the whole route. It does not hold how the credential is
// sent (inject), the request rules, or the values of guest.env, so an edit
// to one of those keeps the digest. docs/security.md says so.
type RouteRow struct {
	GitInsteadOf []string `json:"gitInsteadOf"`
	GuestEnv     []string `json:"guestEnv"`
	Mode         string   `json:"mode"`
	Name         string   `json:"name"`
	Policy       string   `json:"policy"`
	Preset       string   `json:"preset"`
	Secrets      []string `json:"secrets"`
	Services     []string `json:"services"`
	Upstream     string   `json:"upstream"`
	Vends        bool     `json:"vends"`
}

// Row is r as a RouteRow. A list keeps the order the plan has it in.
func (r PlanRoute) Row() RouteRow {
	list := func(in []string) []string { return append([]string{}, in...) }
	return RouteRow{
		GitInsteadOf: list(r.GitInsteadOf),
		GuestEnv:     list(r.GuestEnv),
		Mode:         r.Mode,
		Name:         r.Name,
		Policy:       r.Policy,
		Preset:       r.Preset,
		Secrets:      list(r.Secrets),
		Services:     list(r.Services),
		Upstream:     r.Upstream,
		Vends:        r.Vends,
	}
}

// Canonical is the canonical JSON of r: sorted keys, no whitespace, and <, >
// and & as they are.
func (r RouteRow) Canonical() []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		// Every field is a string, a bool or a list of strings.
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// Digest is "sha256:" and the hex SHA-256 of the canonical JSON of r.
func (r RouteRow) Digest() string {
	sum := sha256.Sum256(r.Canonical())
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
