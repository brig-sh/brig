// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
)

const (
	// EnrollPath is the route that enrolls a host, relative to the deployment.
	// It is the one place that names the route.
	EnrollPath = "/api/v2/control-room/hosts/enroll"

	// DefaultTimeout is how long one enrollment request may take.
	DefaultTimeout = 10 * time.Second

	// maxBody bounds the response read. A real answer is under 8 KiB, most of
	// it the composite public key.
	maxBody = 64 << 10

	// algorithmEd25519 is what a record with no signing algorithm was pinned
	// to: every record written before the composite key. Brig verifies no lease
	// with it.
	algorithmEd25519 = "ed25519"
)

// Errors a caller tells apart. None of them carries the token or the host key.
var (
	// ErrRevoked is a 403 host_revoked: the enrollment of this machine by this
	// person was revoked.
	ErrRevoked = errors.New("the server revoked this host's enrollment")
	// ErrContained is a 403 host_revoked whose reason is contained: the
	// deployment contained this host after a kill or a credential revoke. An
	// administrator can release it, so it leaves no revoked marker.
	ErrContained = errors.New("the server contained this host")
	// ErrKeyOff is a 403 host_revoked whose reason is key_off: the deployment
	// turned this host's key off, by an administrator or after two chains
	// signed by one key, and did not revoke the host. An owner or an
	// administrator can reinstate it, after which a new login enrolls it with
	// a new signing key. It leaves no revoked marker, so the next run or
	// login asks the deployment again.
	ErrKeyOff = errors.New("the server turned this host's key off")
	// ErrSignInInvalid is a 401: the server does not accept the sign-in.
	ErrSignInInvalid = errors.New("the server does not accept the sign-in")
	// ErrSigningKeyChanged is a later enrollment that returned another signing
	// key than the one pinned at the first.
	ErrSigningKeyChanged = errors.New("the server's signing key changed")
)

// Deps are what Enroll needs from the host. A zero field takes its default.
type Deps struct {
	// HTTP sends the request. The default sends no redirect on, so the bearer
	// token never goes to another host.
	HTTP *http.Client
	// Timeout bounds the request; the default is DefaultTimeout.
	Timeout time.Duration
	// LeaseTimeout bounds one lease request, the whole of it; the default is
	// DefaultLeaseTimeout.
	LeaseTimeout time.Duration
	// Hostname, MachineID and HardwareSerial describe this host.
	Hostname       func() (string, error)
	MachineID      func() (string, error)
	HardwareSerial func() string
	// Version is the brig version sent with the request.
	Version string
	// Now is the clock for EnrolledAt.
	Now func() time.Time
	// GenerateReportingKey makes the host's own signing key, the one it signs its
	// report batches with. The default is compsig.GenerateKey. The public half
	// goes to the deployment at enrollment and the private half into the record.
	GenerateReportingKey func() (*compsig.PrivateKey, error)
	// TPM makes the ECDSA half of a managed host's key; nil, the default, is
	// no TPM. Enroll, for a laptop, never uses it.
	TPM TPM
	// Key is where a managed enrollment makes the host's key.
	Key KeyChoice
}

func (d Deps) withDefaults() Deps {
	if d.Timeout <= 0 {
		d.Timeout = DefaultTimeout
	}
	if d.LeaseTimeout <= 0 {
		d.LeaseTimeout = DefaultLeaseTimeout
	}
	if d.HTTP == nil {
		d.HTTP = nofireauth.NewHTTPClient(d.Timeout)
	}
	if d.Hostname == nil {
		d.Hostname = HostName
	}
	if d.MachineID == nil {
		d.MachineID = MachineID
	}
	if d.HardwareSerial == nil {
		d.HardwareSerial = HardwareSerial
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.GenerateReportingKey == nil {
		d.GenerateReportingKey = compsig.GenerateKey
	}
	return d
}

// HostRecord is one enrollment of this host with one deployment.
type HostRecord struct {
	Deployment  string `json:"deployment"`
	ConnectorID string `json:"connector_id"`
	Host        string `json:"host"`
	MachineID   string `json:"machine_id"`
	Team        string `json:"team,omitempty"`
	// Teams is every team the signed-in person was in at the last brig login.
	// A host belongs to all the teams of its owner, not to one of them, so
	// Team alone cannot describe it. A record written before Brig kept the
	// list has only Team; TeamList reads either.
	Teams            []string `json:"teams,omitempty"`
	ReportOnly       bool     `json:"report_only"`
	HostKey          string   `json:"host_key"`
	SigningKeyID     string   `json:"signing_key_id"`
	SigningPublicKey []byte   `json:"signing_public_key"`
	// SigningAlgorithm is the algorithm of SigningPublicKey. It is empty in a
	// record written before Brig pinned it, which means ed25519; see
	// Algorithm.
	SigningAlgorithm string `json:"signing_algorithm,omitempty"`
	// ReportingKeyID, ReportingKey and ReportingCustody are the host's own
	// signing key, the one it signs its report batches with. ReportingKey is the
	// secret half, kept in the keychain beside the host key; the others are safe
	// to show. For a key whose ECDSA half is in the TPM it holds the ML-DSA-87
	// seed and the TPM key reference instead; see HostRecord.Signer. A record
	// written before this field was added holds none, and such a host reports
	// nothing until the next brig login mints one.
	ReportingKeyID   string `json:"reporting_key_id,omitempty"`
	ReportingKey     string `json:"reporting_key,omitempty"`
	ReportingCustody string `json:"reporting_custody,omitempty"`
	// Trust is the SSL_CERT_FILE and SSL_CERT_DIR the person accepted at login,
	// as absolute paths, keyed by the variable name. The reporting agent sends
	// only when the environment's trust store is unset or equal to these, so it
	// never reads a trust store the sign-in did not accept, and it never reads
	// the sign-in itself.
	Trust      map[string]string `json:"trust,omitempty"`
	EnrolledAt time.Time         `json:"enrolled_at"`
	// Revoked is set when the deployment answered host_revoked at enrollment.
	// The record stays, with its pinned key, so a run is refused instead of
	// running as if the host were not enrolled. A later enrollment that the
	// deployment accepts replaces it; brig logout deletes it.
	Revoked   bool      `json:"revoked,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitzero"`
	// Contain is the person's answer at login when the deployment granted the
	// contain or the introspect capability: ContainAccepted or ContainDeclined,
	// or "" when it was not asked. One question covers both: introspection
	// installs a warden that can hold and kill this host's sandboxes, which is
	// what contain lets the deployment do. The agent takes containment
	// commands only when it is ContainAccepted, so a lease that later grants
	// contain does not reach a host whose person was never asked.
	Contain string `json:"contain,omitempty"`
	// Introspection is set by brig host introspection enable and cleared by
	// disable. On such a host the warden reports the broker's routes, refusals
	// included, so the reporting agent leaves its broker_decision source out
	// and a refusal reaches the deployment once.
	Introspection bool `json:"introspection,omitempty"`
	// Managed is set for a host that brig host enroll enrolled with a one-time
	// token, with no person signed in. Nothing serves such a record yet: a run,
	// the reporting agent, brig login and logout, and every brig host verb but
	// status leave it alone. Environment is the Control Room environment of its
	// connector. Both are left out of the stored form when empty, so a laptop's
	// stored record reads as it did.
	Managed     bool   `json:"managed,omitempty"`
	Environment string `json:"environment,omitempty"`
	// Offered is the capabilities the enrollment answer named. It is not kept:
	// brig login reads it to ask about contain before the record is stored, and
	// afterwards only the lease says what the deployment grants.
	Offered []string `json:"-"`
	// NoTPM is why a managed enrollment made the key in software rather than
	// in the TPM, or nil. It is not kept: brig host enroll shows it once.
	NoTPM error `json:"-"`
}

// The answers HostRecord.Contain holds.
const (
	ContainAccepted = "accepted"
	ContainDeclined = "declined"
)

// Runnable reports whether a run on the machine machineID can ask for a lease
// with r. A run gets none with a revoked record or a managed host's, and
// Decide refuses one pinned to another signing algorithm or made on another
// machine. An empty machineID, one that could not be read, skips the machine
// check, as Decide does.
func (r HostRecord) Runnable(machineID string) bool {
	if r.Revoked || r.Managed || r.Algorithm() != compsig.Algorithm {
		return false
	}
	return machineID == "" || CheckMachine(r.MachineID, machineID) == nil
}

// Algorithm is the signing algorithm the record pinned, with an empty field
// read as ed25519.
func (r HostRecord) Algorithm() string {
	if r.SigningAlgorithm == "" {
		return algorithmEd25519
	}
	return r.SigningAlgorithm
}

type enrollRequest struct {
	Host           string            `json:"host"`
	MachineID      string            `json:"machine_id"`
	HardwareSerial string            `json:"hardware_serial,omitempty"`
	BrigVersion    string            `json:"brig_version"`
	SigningKey     *enrollSigningKey `json:"signing_key,omitempty"`
}

// enrollSigningKey is the host's own signing key as the enroll request carries
// it: the algorithm, the public half as base64, and the custody grade of how
// the private half is held. The grade is the one the key's signer reports:
// user-readable for a key the record holds whole, which any process of the
// user can read, and hardware for one whose ECDSA half is in the TPM. The
// server records it with every later batch.
type enrollSigningKey struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Custody   string `json:"custody"`
}

type enrollResponse struct {
	Connector struct {
		ID   string `json:"id"`
		Host string `json:"host"`
		Team string `json:"team"`
		// Teams is nil when an older server does not send it, and empty when
		// the person is in no team.
		Teams      []string `json:"teams"`
		ReportOnly bool     `json:"report_only"`
		// Environment is kept for a managed host only.
		Environment environmentName `json:"environment"`
	} `json:"connector"`
	HostKey string `json:"host_key"`
	// Capabilities is what the deployment grants this host, as a lease names
	// them. A deployment that does not send it grants nothing here; the first
	// lease still can.
	Capabilities []string `json:"capabilities"`
	Signing      struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
		PublicKey string `json:"public_key"`
	} `json:"signing"`
}

// environmentName is the name of a connector's environment. The server sends
// the environment as an object, of which Brig keeps the name, or as null for a
// connector that has none. A plain string is read as the name, so an answer in
// that older form still enrolls the host.
type environmentName string

// errEnvironmentShape is the error of an environment that is neither an
// object with a string name, a string nor null. Whether encoding/json adds the
// field's path to an error a custom decoder returns depends on the Go release,
// so record names the field itself when it sees this error.
var errEnvironmentShape = errors.New("the environment has the wrong type")

func (n *environmentName) UnmarshalJSON(data []byte) error {
	if len(data) != 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return errEnvironmentShape
		}
		*n = environmentName(s)
		return nil
	}
	// A null leaves env empty, and any other type is an error of its own.
	var env struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return errEnvironmentShape
	}
	*n = environmentName(env.Name)
	return nil
}

type errorResponse struct {
	Code  string `json:"code"`
	Error struct {
		Code string `json:"code"`
	} `json:"error"`
	// Holder is the connector that already holds the host name, sent with a
	// 409 host_connector_taken. An older server does not send it.
	Holder *struct {
		ConnectorID string `json:"connector_id"`
	} `json:"holder"`
}

// is reports whether the answer carries code, as error.code or as the
// top-level code.
func (e errorResponse) is(code string) bool {
	return e.Code == code || e.Error.Code == code
}

// Enroll enrolls this host with the deployment d, using the access token of the
// sign-in. It returns the record to keep. ErrRevoked, ErrContained, ErrKeyOff
// and ErrSignInInvalid mean the server answered 403 host_revoked, 403
// host_revoked with the reason contained or key_off, or 401. A 409 host_connector_taken
// means another connector of the account, such as an operator agent, already
// holds the host name; its error names the host name and, when the server sends
// it as a UUID, the holder's connector id, and says that an administrator must
// revoke that connector. Any other error means the enrollment did not happen,
// and its text is safe to show: it holds no token and no key.
func Enroll(ctx context.Context, deps Deps, d nofireauth.Deployment, token string) (HostRecord, error) {
	deps = deps.withDefaults()
	e, err := newEnrollment(deps, false)
	if err != nil {
		return HostRecord{}, err
	}
	status, raw, _, err := e.post(ctx, deps, d, EnrollPath, token)
	if err != nil {
		return HostRecord{}, err
	}

	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return HostRecord{}, ErrSignInInvalid
	case http.StatusForbidden:
		var er errorResponse
		if json.Unmarshal(raw, &er) == nil && er.is("host_revoked") {
			return HostRecord{}, revokedOrContained(raw)
		}
		return HostRecord{}, fmt.Errorf("%s refused the enrollment (HTTP 403)", d)
	case http.StatusConflict:
		if err := connectorTaken(d, e.host, raw); err != nil {
			return HostRecord{}, err
		}
		return HostRecord{}, fmt.Errorf("%s answered the enrollment with HTTP %d", d, status)
	case http.StatusNotFound:
		return HostRecord{}, fmt.Errorf("%s does not support host enrollment (HTTP 404)", d)
	default:
		return HostRecord{}, fmt.Errorf("%s answered the enrollment with HTTP %d", d, status)
	}
	return e.record(deps, d, raw, false)
}

// enrollment is one enrollment request, made before it is sent: the host as it
// describes itself, and the host's own signing key, minted here so its public
// half can go in the request. The private half is kept only in the record of
// a successful enrollment, never written on a request that then fails.
type enrollment struct {
	host, mid string
	key       hostKey
	body      []byte
}

// newEnrollment reads the host name and the machine id, mints the signing key,
// in the TPM for a managed host when deps says so, and builds the body. Brig
// enrolls a laptop and a managed host with the same body, so the deployment
// reads both the same way.
func newEnrollment(deps Deps, managed bool) (enrollment, error) {
	host, err := deps.Hostname()
	host = strings.ToLower(strings.TrimSpace(host))
	if errors.Is(err, ErrInvalidHostName) {
		return enrollment{}, err
	}
	if err != nil || host == "" {
		return enrollment{}, errors.New("cannot read the host name")
	}
	mid, err := deps.MachineID()
	if err != nil {
		return enrollment{}, err
	}
	key, err := makeKey(deps, managed)
	if err != nil {
		return enrollment{}, err
	}
	signing := &enrollSigningKey{
		Algorithm: compsig.Algorithm,
		PublicKey: base64.StdEncoding.EncodeToString(key.signer.Public()),
		Custody:   key.signer.Custody(),
	}
	body, err := json.Marshal(enrollRequest{Host: host, MachineID: mid, HardwareSerial: deps.HardwareSerial(), BrigVersion: deps.Version, SigningKey: signing})
	if err != nil {
		return enrollment{}, errors.New("cannot build the enrollment request")
	}
	return enrollment{host: host, mid: mid, key: key, body: body}, nil
}

// post sends the request to path of d with token as the bearer, and returns
// the status and the body of the answer. sent is false only when the request
// never left this host. No error holds the token.
func (e enrollment) post(ctx context.Context, deps Deps, d nofireauth.Deployment, path, token string) (status int, raw []byte, sent bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, deps.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.String()+path, bytes.NewReader(e.body))
	if err != nil {
		return 0, nil, false, errors.New("the enrollment address is not valid")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "brig/"+deps.Version)
	resp, err := deps.HTTP.Do(req)
	if err != nil {
		// The text of a transport error names the URL, never a header.
		return 0, nil, true, fmt.Errorf("cannot reach %s: %s", d, nofireauth.CleanLine(redact(err.Error(), token)))
	}
	defer resp.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return 0, nil, true, fmt.Errorf("cannot read the answer of %s", d)
	}
	if len(raw) > maxBody {
		return 0, nil, true, fmt.Errorf("the answer of %s is larger than %d KiB", d, maxBody>>10)
	}
	return resp.StatusCode, raw, true, nil
}

// record checks a successful answer and returns the record to keep, marked
// managed when managed is true.
func (e enrollment) record(deps Deps, d nofireauth.Deployment, raw []byte, managed bool) (HostRecord, error) {
	var r enrollResponse
	if err := json.Unmarshal(raw, &r); err != nil {
		// The text of a type error can quote the answer, which holds the host
		// key, so only the name of the field is shown.
		var te *json.UnmarshalTypeError
		switch {
		case errors.Is(err, errEnvironmentShape):
			return HostRecord{}, fmt.Errorf("the enrollment answer of %s is not the expected shape: the field connector.environment has the wrong type", d)
		case !errors.As(err, &te):
			return HostRecord{}, fmt.Errorf("the enrollment answer of %s is not valid JSON", d)
		case te.Field == "":
			return HostRecord{}, fmt.Errorf("the enrollment answer of %s is not the expected shape", d)
		}
		return HostRecord{}, fmt.Errorf("the enrollment answer of %s is not the expected shape: the field %s has the wrong type", d, te.Field)
	}
	pub, err := checkAnswer(r)
	if err == nil && managed && r.Connector.Environment == "" {
		err = errors.New("it names no environment")
	}
	if err != nil {
		return HostRecord{}, fmt.Errorf("the enrollment answer of %s is not valid: %w", d, err)
	}
	rec := HostRecord{
		Deployment:       d.String(),
		ConnectorID:      r.Connector.ID,
		Host:             e.host,
		MachineID:        e.mid,
		Team:             r.Connector.Team,
		ReportOnly:       r.Connector.ReportOnly,
		HostKey:          r.HostKey,
		SigningKeyID:     r.Signing.KeyID,
		SigningPublicKey: pub,
		SigningAlgorithm: compsig.Algorithm,
		ReportingKeyID:   e.key.signer.KeyID(),
		ReportingKey:     e.key.stored,
		ReportingCustody: e.key.signer.Custody(),
		EnrolledAt:       deps.Now().UTC(),
		Offered:          r.Capabilities,
		NoTPM:            e.key.noTPM,
	}
	if managed {
		// Only a managed record carries these, so a laptop's stored record
		// stays byte for byte what it was.
		rec.Managed, rec.Environment = true, string(r.Connector.Environment)
	} else {
		// A managed host has no owner, so it is in the one team its token
		// names and keeps no list.
		rec.Teams = answerTeams(r)
		// A server that puts a laptop in every team of its owner sends an empty
		// team beside the list. Team then takes the first of the list, so a
		// reader of the team field, written before the list, still finds one.
		if rec.Team == "" && len(rec.Teams) != 0 {
			rec.Team = rec.Teams[0]
		}
	}
	if h := strings.ToLower(strings.TrimSpace(r.Connector.Host)); h != "" {
		rec.Host = h
	}
	return rec, nil
}

// connectorTaken is the error of a 409 host_connector_taken, or nil for any
// other answer. An enrollment never takes over a host name that another
// connector holds, so only an administrator can free it. The text is Brig's
// own: of the server's answer only a connector id that parses as a UUID
// reaches it, so the server cannot put words on the terminal.
func connectorTaken(d nofireauth.Deployment, host string, raw []byte) error {
	var e errorResponse
	if json.Unmarshal(raw, &e) != nil || !e.is("host_connector_taken") {
		return nil
	}
	held := ""
	if e.Holder != nil && isUUID(e.Holder.ConnectorID) {
		held = " (connector " + e.Holder.ConnectorID + ")"
	}
	return errors.New(nofireauth.CleanMessage(fmt.Sprintf(
		"another connector of %s already holds the host name %s%s; an administrator of %s must revoke it before this host can enroll",
		d, host, held, d)))
}

// answerTeams is the team list of an enrollment answer. An older server sends
// only team, which then is the one team the host is known to be in.
func answerTeams(r enrollResponse) []string {
	if r.Connector.Teams != nil {
		return r.Connector.Teams
	}
	if r.Connector.Team != "" {
		return []string{r.Connector.Team}
	}
	return nil
}

// TeamList is the teams of the record as of the last brig login. A record
// written before Brig kept the list holds only Team, which is then the list.
func (r HostRecord) TeamList() []string {
	if len(r.Teams) != 0 {
		return r.Teams
	}
	if r.Team != "" {
		return []string{r.Team}
	}
	return nil
}

// checkAnswer validates a 200 answer and returns the signing public key. The
// errors name the field, never its value.
func checkAnswer(r enrollResponse) ([]byte, error) {
	switch {
	case r.Connector.ID == "":
		return nil, errors.New("the connector id is empty")
	case r.HostKey == "":
		return nil, errors.New("the host key is empty")
	case r.Signing.KeyID == "":
		return nil, errors.New("the signing key id is empty")
	case r.Signing.Algorithm != compsig.Algorithm:
		// ed25519 included: the deployment no longer signs with it, and a key
		// pinned now would have to verify every lease to come.
		return nil, errors.New("the signing algorithm is not " + compsig.Algorithm)
	}
	pub, err := base64.StdEncoding.DecodeString(r.Signing.PublicKey)
	if err != nil || len(pub) != compsig.PublicKeySize {
		return nil, fmt.Errorf("the signing public key is not %d bytes of base64", compsig.PublicKeySize)
	}
	if _, err := compsig.ParsePublicKey(pub); err != nil {
		return nil, errors.New("the signing public key is not a valid " + compsig.Algorithm + " key")
	}
	if r.Signing.KeyID != compsig.KeyID(pub) {
		return nil, errors.New("the signing key id does not match the signing public key")
	}
	return pub, nil
}

// isUUID reports whether s is a UUID in its canonical text form: 32 hex digits
// in groups of 8, 4, 4, 4 and 12, joined by dashes.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case '0' <= c && c <= '9', 'a' <= c && c <= 'f', 'A' <= c && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// redact removes the token from s, for text that comes from a library.
func redact(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[token]")
}
