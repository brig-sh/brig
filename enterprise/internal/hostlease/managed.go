// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
)

// EnrollManagedPath is the route that enrolls a managed host with a one-time
// token, relative to the deployment.
const EnrollManagedPath = "/api/v2/control-room/hosts/enroll-managed"

// enrollTokenPrefix and enrollTokenChars are the shape of a one-time
// enrollment token: the prefix, then 32 random bytes as unpadded base64url.
const (
	enrollTokenPrefix = "crenr_"
	enrollTokenChars  = 43
)

// ErrEnrollmentTokenInvalid is a 403 enrollment_token_invalid. The server
// gives one code for a token that is unknown, expired or already used, so
// that an answer does not tell which.
var ErrEnrollmentTokenInvalid = errors.New("the Control Room does not accept the enrollment token: it is unknown, expired or already used. Ask an administrator for a new one")

// LooksLikeEnrollmentToken reports whether s starts as an enrollment token
// does, so a command can refuse one given where it would be shown.
func LooksLikeEnrollmentToken(s string) bool {
	return len(s) >= len(enrollTokenPrefix) && s[:len(enrollTokenPrefix)] == enrollTokenPrefix
}

// CheckEnrollmentToken returns an error when t is not shaped as an enrollment
// token. The error never holds t.
func CheckEnrollmentToken(t string) error {
	if !LooksLikeEnrollmentToken(t) || len(t) != len(enrollTokenPrefix)+enrollTokenChars {
		return errors.New("the enrollment token is not crenr_ followed by 43 base64url characters")
	}
	for _, c := range t[len(enrollTokenPrefix):] {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_':
		default:
			return errors.New("the enrollment token is not crenr_ followed by 43 base64url characters")
		}
	}
	return nil
}

// EnrollManaged enrolls this host with the deployment d as a managed host,
// with the one-time enrollment token an administrator minted, and returns the
// record to keep, marked managed and with containment accepted: the
// deployment enrolls a managed host only on that term. The request is the one
// Enroll sends, with a new signing key, made where deps.Key says.
//
// ErrEnrollmentTokenInvalid, ErrRevoked, ErrContained and ErrKeyOff are the
// server's refusals. An error once the request went out and before a valid
// 201 was read, and a status of 500 or above, say that the token may be
// spent. An error of the TPM, ErrTPMFailed or tpmkey.ErrUnavailable under
// KeyRequireTPM, comes before the request, so the token is not spent. No
// error holds the token, the host key or a signing key.
func EnrollManaged(ctx context.Context, deps Deps, d nofireauth.Deployment, token string) (HostRecord, error) {
	if err := CheckEnrollmentToken(token); err != nil {
		return HostRecord{}, err
	}
	deps = deps.withDefaults()
	e, err := newEnrollment(deps, true)
	if err != nil {
		return HostRecord{}, err
	}
	// The server may have spent the token on a request whose answer is lost:
	// a retry with it is then refused as enrollment_token_invalid.
	spent := func(err error) error {
		return fmt.Errorf("%w. The host may be enrolled and the token spent; if a retry is refused, ask an administrator for a new token", err)
	}
	status, raw, sent, err := e.post(ctx, deps, d, EnrollManagedPath, token)
	switch {
	case err != nil && sent:
		return HostRecord{}, spent(err)
	case err != nil:
		return HostRecord{}, err
	}
	var er errorResponse
	_ = json.Unmarshal(raw, &er)
	switch {
	case status == http.StatusCreated:
		rec, err := e.record(deps, d, raw, true)
		if err != nil {
			return HostRecord{}, spent(err)
		}
		rec.Contain = ContainAccepted
		return rec, nil
	case status >= 200 && status < 300:
		return HostRecord{}, spent(fmt.Errorf("%s answered the enrollment with HTTP %d, not 201, so Brig kept nothing", d, status))
	case status == http.StatusForbidden && er.is("enrollment_token_invalid"):
		return HostRecord{}, ErrEnrollmentTokenInvalid
	case status == http.StatusForbidden && er.is("host_revoked"):
		return HostRecord{}, revokedOrContained(raw)
	case status == http.StatusForbidden:
		return HostRecord{}, fmt.Errorf("%s refused the enrollment (HTTP 403)", d)
	case status == http.StatusConflict:
		if err := connectorTaken(d, e.host, raw); err != nil {
			return HostRecord{}, err
		}
	case status == http.StatusTooManyRequests:
		return HostRecord{}, fmt.Errorf("%s is limiting enrollment requests (HTTP 429). Wait, then try again", d)
	case status == http.StatusServiceUnavailable && er.is("signing_unavailable"):
		return HostRecord{}, fmt.Errorf("%s cannot sign for a new host now (signing_unavailable). Try again later", d)
	case status == http.StatusNotFound:
		return HostRecord{}, fmt.Errorf("%s does not support managed host enrollment (HTTP 404)", d)
	case status >= 500:
		// A gateway's 502 or 504 can come after the Control Room committed
		// the enrollment, as a lost answer can. signing_unavailable, above, is
		// the server's own refusal and spends nothing.
		return HostRecord{}, spent(fmt.Errorf("%s answered the enrollment with HTTP %d", d, status))
	}
	return HostRecord{}, fmt.Errorf("%s answered the enrollment with HTTP %d", d, status)
}
