// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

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

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

const (
	// DescriptorPath is the route that issues a descriptor, relative to the
	// deployment, with the connector id in place of %s.
	DescriptorPath = "/api/v2/control-room/hosts/%s/introspection"

	// DefaultDescriptorTimeout bounds one descriptor request. Enable runs in
	// the foreground, not in a run, so it can wait longer than a lease.
	DefaultDescriptorTimeout = 15 * time.Second

	maxDescriptorBody = 64 << 10
)

// Answers of the deployment that stop Enable. None carries the token.
var (
	// ErrNotOffered is a 404 introspection_not_offered, or a 404 with no code:
	// the deployment does not describe a bundle for this host.
	ErrNotOffered = errors.New("the deployment does not offer introspection for this host")
	// ErrNotGranted is a 403 introspect_not_granted: the account or team does
	// not grant introspection.
	ErrNotGranted = errors.New("the deployment does not grant introspection to this host")
	// ErrUnreachable is a transport error, a timeout, a 5xx or an answer that
	// is not a descriptor.
	ErrUnreachable = errors.New("the deployment could not be reached")
)

type descriptorResponse struct {
	Statement string `json:"statement"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// FetchDescriptor asks the record's deployment for the descriptor of this
// host's platform and variant, with the sign-in's access token. It returns the
// descriptor unverified; VerifyDescriptor is the next step. A 401 is
// hostlease.ErrSignInInvalid and a 403 host_revoked hostlease.ErrRevoked, as
// for a lease. No error holds the token.
func FetchDescriptor(ctx context.Context, client *http.Client, rec hostlease.HostRecord, token, platform, variant, version string) (Signed, error) {
	if rec.Deployment == "" || rec.ConnectorID == "" {
		return Signed{}, fmt.Errorf("%w: the host record names no deployment or connector", ErrUnreachable)
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultDescriptorTimeout)
	defer cancel()
	q := url.Values{"platform": {platform}, "variant": {variant}}
	target := strings.TrimSuffix(rec.Deployment, "/") + fmt.Sprintf(DescriptorPath, url.PathEscape(rec.ConnectorID)) + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, http.NoBody)
	if err != nil {
		return Signed{}, fmt.Errorf("%w: the descriptor address is not valid", ErrUnreachable)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "brig/"+version)
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Signed{}, fmt.Errorf("%w: no answer from %s within %s", ErrUnreachable, rec.Deployment, DefaultDescriptorTimeout)
		}
		return Signed{}, fmt.Errorf("%w: cannot reach %s", ErrUnreachable, rec.Deployment)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDescriptorBody+1))
	if err != nil || len(raw) > maxDescriptorBody {
		return Signed{}, fmt.Errorf("%w: cannot read the answer of %s", ErrUnreachable, rec.Deployment)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var r descriptorResponse
		if err := json.Unmarshal(raw, &r); err != nil {
			return Signed{}, fmt.Errorf("%w: the descriptor answer of %s is not valid JSON", ErrUnreachable, rec.Deployment)
		}
		stmt, err1 := base64.StdEncoding.DecodeString(r.Statement)
		sig, err2 := base64.StdEncoding.DecodeString(r.Signature)
		if err1 != nil || err2 != nil || len(stmt) == 0 || len(sig) == 0 || r.KeyID == "" {
			return Signed{}, fmt.Errorf("%w: the descriptor answer of %s is incomplete", ErrUnreachable, rec.Deployment)
		}
		return Signed{Statement: stmt, Signature: sig, KeyID: r.KeyID}, nil
	case http.StatusUnauthorized:
		return Signed{}, hostlease.ErrSignInInvalid
	case http.StatusForbidden:
		switch errorCode(raw) {
		case "host_revoked":
			return Signed{}, hostlease.ErrRevoked
		case "introspect_not_granted":
			return Signed{}, ErrNotGranted
		}
	case http.StatusNotFound:
		// Unlike a lease, a bare 404 means the same as the code: a deployment
		// without the route offers nothing, and nothing is installed.
		return Signed{}, ErrNotOffered
	}
	return Signed{}, fmt.Errorf("%w: %s answered with HTTP %d", ErrUnreachable, rec.Deployment, resp.StatusCode)
}

// errorCode is the code of {"code":"x"}, {"error":{"code":"x"}} or
// {"error":"x"}, or "".
func errorCode(raw []byte) string {
	var a struct {
		Code  string          `json:"code"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &a) != nil {
		return ""
	}
	if a.Code != "" {
		return a.Code
	}
	var s string
	if json.Unmarshal(a.Error, &s) == nil {
		return s
	}
	var o struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(a.Error, &o) == nil {
		return o.Code
	}
	return ""
}
