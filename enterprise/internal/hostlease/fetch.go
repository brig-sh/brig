// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// LeasePath is the route that issues a lease, relative to the deployment,
	// with the connector id in place of %s. It is the one place that names the
	// route.
	LeasePath = "/api/v2/control-room/hosts/%s/lease"

	// DefaultLeaseTimeout is how long one lease request may take, whole.
	DefaultLeaseTimeout = 3 * time.Second

	// maxLeaseBody bounds the response read. A lease holds one policy.
	maxLeaseBody = 1 << 20
)

// Answers of the server that stop a run. Each is distinct, and none carries the
// token or the host key.
var (
	// ErrPolicyRevoked is a 409 policy_revoked: the policy that applies to this
	// host was revoked, so no lease is issued.
	ErrPolicyRevoked = errors.New("the policy that applies to this host was revoked")
	// ErrUnknownHost is a 404 unknown_host: the server has no such host, as
	// when the host record is stale. A 404 with no such code is an outage. (ErrRevoked, ErrContained and ErrSignInInvalid are in enroll.go.)
	ErrUnknownHost = errors.New("the server does not know this host")
	// ErrUnreachable is an outage: a network error, a timeout, a 5xx, or an
	// answer that is not a lease. A run goes on under the lease it holds.
	ErrUnreachable = errors.New("the server could not be reached")
)

// ErrSignInUnusable marks an ErrUnreachable for which no request was sent,
// because the sign-in has expired, did not answer or was not accepted.
var ErrSignInUnusable = errors.New("the sign-in cannot be used")

// unreachable is an ErrUnreachable with a reason that is safe to print.
func unreachable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnreachable, fmt.Sprintf(format, a...))
}

type leaseResponse struct {
	Statement string `json:"statement"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// FetchLease asks the deployment of the record for a lease, with the access
// token of the sign-in. It returns the lease unverified: only its Signed part
// is set, and VerifyLease is the next step.
//
// It maps the answers apart: ErrRevoked (403 host_revoked), ErrContained and
// ErrKeyOff (403 host_revoked with the reason contained or key_off),
// ErrSignInInvalid (401),
// ErrPolicyRevoked (409 policy_revoked) and ErrUnknownHost (404 unknown_host)
// are answers of the server and stop a run. Every other outcome is an
// ErrUnreachable: a transport error, a timeout of Deps.LeaseTimeout, a 5xx, an
// unexpected status, or a body that is too large or is not a lease. No error
// holds the token.
func FetchLease(ctx context.Context, deps Deps, rec HostRecord, token string) (Lease, error) {
	deps = deps.withDefaults()
	if rec.Deployment == "" || rec.ConnectorID == "" {
		return Lease{}, unreachable("the host record names no deployment or connector")
	}
	ctx, cancel := context.WithTimeout(ctx, deps.LeaseTimeout)
	defer cancel()
	target := strings.TrimSuffix(rec.Deployment, "/") + fmt.Sprintf(LeasePath, url.PathEscape(rec.ConnectorID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, http.NoBody)
	if err != nil {
		return Lease{}, unreachable("the lease address is not valid")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "brig/"+deps.Version)
	resp, err := deps.HTTP.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Lease{}, unreachable("no answer from %s within %s", rec.Deployment, deps.LeaseTimeout)
		}
		return Lease{}, unreachable("cannot reach %s: %s", rec.Deployment, redact(cleanTransport(err), token))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLeaseBody+1))
	if err != nil {
		return Lease{}, unreachable("cannot read the answer of %s", rec.Deployment)
	}
	if len(raw) > maxLeaseBody {
		return Lease{}, unreachable("the answer of %s is larger than %d KiB", rec.Deployment, maxLeaseBody>>10)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return decodeLease(rec.Deployment, raw)
	case http.StatusUnauthorized:
		return Lease{}, ErrSignInInvalid
	case http.StatusNotFound:
		// A bare 404 is a proxy, a captive portal or a server without the
		// route, which is an outage. Only the server's own code says it does
		// not know this host.
		if errorCode(raw) == "unknown_host" {
			return Lease{}, ErrUnknownHost
		}
	case http.StatusForbidden:
		if errorCode(raw) == "host_revoked" {
			return Lease{}, revokedOrContained(raw)
		}
	case http.StatusConflict:
		if errorCode(raw) == "policy_revoked" {
			return Lease{}, ErrPolicyRevoked
		}
	}
	return Lease{}, unreachable("%s answered with HTTP %d", rec.Deployment, resp.StatusCode)
}

// cleanTransport is the text of a transport error with the request URL's query
// and user info left out. The error of net/http names the URL, which holds no
// secret here: the token travels in a header.
func cleanTransport(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

func decodeLease(deployment string, raw []byte) (Lease, error) {
	var r leaseResponse
	if err := json.Unmarshal(raw, &r); err != nil {
		return Lease{}, unreachable("the lease answer of %s is not valid JSON", deployment)
	}
	stmt, err1 := decodeBase64(r.Statement)
	sig, err2 := decodeBase64(r.Signature)
	if err1 != nil || err2 != nil || len(stmt) == 0 || len(sig) == 0 || r.KeyID == "" {
		return Lease{}, unreachable("the lease answer of %s is incomplete", deployment)
	}
	return Lease{Signed: Signed{Statement: stmt, Signature: sig, KeyID: r.KeyID}}, nil
}

// decodeBase64 reads standard base64, padded or not.
func decodeBase64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// The reasons the deployment puts beside host_revoked: a host it contained,
// and a host whose key it turned off without revoking it.
const (
	reasonContained = "contained"
	reasonKeyOff    = "key_off"
)

// revokedOrContained is the error of a 403 host_revoked: ErrContained or
// ErrKeyOff when its reason says so, ErrRevoked for anything else. A body
// with no reason, or one this build does not know, is a revocation, so a
// server Brig does not understand still stops the run.
func revokedOrContained(raw []byte) error {
	switch errorReason(raw) {
	case reasonContained:
		return ErrContained
	case reasonKeyOff:
		return ErrKeyOff
	}
	return ErrRevoked
}

// errorReason is the reason beside the code of an error body, as error.reason
// or as the top-level reason. It is "" for anything else.
func errorReason(raw []byte) string {
	var e struct {
		Reason string          `json:"reason"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	if e.Reason != "" {
		return e.Reason
	}
	var o struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(e.Error, &o) == nil {
		return o.Reason
	}
	return ""
}

// errorCode is the error code of an error body, in the shapes the enrollment
// route also answers with: {"code":"x"}, {"error":{"code":"x"}} and
// {"error":"x"}. It is "" for anything else.
func errorCode(raw []byte) string {
	var e struct {
		Code  string          `json:"code"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	if e.Code != "" {
		return e.Code
	}
	var s string
	if json.Unmarshal(e.Error, &s) == nil {
		return s
	}
	var o struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(e.Error, &o) == nil {
		return o.Code
	}
	return ""
}
