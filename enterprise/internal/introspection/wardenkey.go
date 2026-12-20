// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"bytes"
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

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// The warden reports through a connector of its own: the deployment knows it
// as the warden of this host, its batches are signed with its own composite
// key, and it can be revoked without touching the host's key. Enable makes it,
// Disable revokes it.
const (
	// WardenPath is the route that enrolls (POST) and revokes (DELETE) the
	// warden connector of a host, with the host's connector id in place of %s.
	WardenPath = "/api/v2/control-room/hosts/%s/warden"

	// WardenEnrollType is the type of the statement the host signs to vouch
	// for the warden's key.
	WardenEnrollType = "brig.warden-enroll/v0"
)

// ErrWardenRefused is the deployment refusing the warden's enrollment.
var ErrWardenRefused = errors.New("the deployment refused the warden's key")

// ErrNoReportingKey is a host record with no reporting key to vouch with: a
// record from before the host had one. brig login mints one.
var ErrNoReportingKey = errors.New("this host has no reporting key to vouch for the warden with. Run brig login")

// WardenEnrollment is what the deployment answers: the warden connector's id
// and its API key.
type WardenEnrollment struct {
	ConnectorID string `json:"connector_id"`
	Key         string `json:"key"`
}

type wardenEnrollStatement struct {
	Type      string `json:"type"`
	Connector string `json:"connector"`
	MachineID string `json:"machine_id"`
	KeyID     string `json:"warden_key_id"`
	PublicKey string `json:"warden_public_key"`
	IssuedAt  string `json:"issued_at"`
}

type signedBlob struct {
	Statement string `json:"statement"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

type wardenEnrollRequest struct {
	// Vouch is the statement naming the warden's public key, signed with the
	// host's own reporting key, which the deployment registered at enrollment.
	Vouch signedBlob `json:"vouch"`
	// Lease is the lease this host holds, as the deployment signed it. The
	// deployment checks it is its own, for this connector and machine, not
	// expired, and grants introspect.
	Lease signedBlob `json:"lease"`
}

// enrollWarden enrolls warden's public key as the warden connector of rec's
// host, vouched by the host's reporting key and its lease, with the sign-in
// token. The request carries the public key only.
func enrollWarden(ctx context.Context, client *http.Client, rec hostlease.HostRecord, lease hostlease.Lease, token string,
	warden *compsig.PrivateKey, now time.Time, version string,
) (WardenEnrollment, error) {
	if rec.ReportingKey == "" || rec.ReportingKeyID == "" {
		return WardenEnrollment{}, ErrNoReportingKey
	}
	host, err := rec.Signer(hostlease.SystemTPM())
	if errors.Is(err, hostlease.ErrKeyGone) {
		return WardenEnrollment{}, err
	}
	if err != nil {
		return WardenEnrollment{}, ErrNoReportingKey
	}
	stmt, err := json.Marshal(wardenEnrollStatement{
		Type: WardenEnrollType, Connector: rec.ConnectorID, MachineID: rec.MachineID,
		KeyID: warden.KeyID(), PublicKey: base64.StdEncoding.EncodeToString(warden.Public()),
		IssuedAt: now.UTC().Truncate(time.Second).Format(time.RFC3339),
	})
	if err != nil {
		return WardenEnrollment{}, err
	}
	sig, err := host.Sign(stmt)
	if err != nil {
		return WardenEnrollment{}, err
	}
	body, err := json.Marshal(wardenEnrollRequest{
		Vouch: signedBlob{base64.StdEncoding.EncodeToString(stmt), base64.StdEncoding.EncodeToString(sig), rec.ReportingKeyID},
		Lease: signedBlob{base64.StdEncoding.EncodeToString(lease.Statement), base64.StdEncoding.EncodeToString(lease.Signature), lease.KeyID},
	})
	if err != nil {
		return WardenEnrollment{}, err
	}
	resp, err := wardenRequest(ctx, client, http.MethodPost, rec, token, body, version)
	if err != nil {
		return WardenEnrollment{}, err
	}
	var got WardenEnrollment
	if err := json.Unmarshal(resp, &got); err != nil || got.ConnectorID == "" || got.Key == "" {
		return WardenEnrollment{}, fmt.Errorf("%w: the answer of %s is not a warden enrollment", ErrUnreachable, rec.Deployment)
	}
	return got, nil
}

// revokeWarden revokes the warden connector of rec's host at the deployment.
// A warden the deployment no longer knows is already revoked.
func revokeWarden(ctx context.Context, client *http.Client, rec hostlease.HostRecord, token, version string) error {
	_, err := wardenRequest(ctx, client, http.MethodDelete, rec, token, nil, version)
	if errors.Is(err, errWardenGone) {
		return nil
	}
	return err
}

var errWardenGone = errors.New("no warden")

func wardenRequest(ctx context.Context, client *http.Client, method string, rec hostlease.HostRecord, token string, body []byte, version string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, DefaultDescriptorTimeout)
	defer cancel()
	target := strings.TrimSuffix(rec.Deployment, "/") + fmt.Sprintf(WardenPath, url.PathEscape(rec.ConnectorID))
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, fmt.Errorf("%w: the warden address is not valid", ErrUnreachable)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "brig/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot reach %s", ErrUnreachable, rec.Deployment)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDescriptorBody+1))
	if err != nil || len(raw) > maxDescriptorBody {
		return nil, fmt.Errorf("%w: cannot read the answer of %s", ErrUnreachable, rec.Deployment)
	}
	switch {
	case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent:
		return raw, nil
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, hostlease.ErrSignInInvalid
	case resp.StatusCode == http.StatusNotFound && method == http.MethodDelete && errorCode(raw) == "unknown_warden":
		return nil, errWardenGone
	case resp.StatusCode == http.StatusForbidden && errorCode(raw) == "host_revoked":
		return nil, hostlease.ErrRevoked
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusConflict:
		return nil, fmt.Errorf("%w: %s", ErrWardenRefused, errorCode(raw))
	}
	return nil, fmt.Errorf("%w: %s answered with HTTP %d", ErrUnreachable, rec.Deployment, resp.StatusCode)
}
