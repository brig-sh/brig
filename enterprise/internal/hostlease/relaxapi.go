// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/wrap"
)

// The relaxation routes of the deployment, relative to it. They take the same
// sign-in as LeasePath.
const (
	// RelaxationsPath files a relaxation for the host whose connector id is
	// in place of %s.
	RelaxationsPath = "/api/v2/control-room/hosts/%s/relaxations"
	// RelaxationPath reads one relaxation of a host: the connector id, then
	// the relaxation id.
	RelaxationPath = "/api/v2/control-room/hosts/%s/relaxations/%s"
	// RelaxationEndPath ends a relaxation early, by its id.
	RelaxationEndPath = "/api/v2/control-room/relaxations/%s/end"

	// maxRelaxBody bounds an answer of a relaxation route.
	maxRelaxBody = 1 << 20
)

// The states of a relaxation as the deployment reports it.
const (
	RelaxPending  = "pending"
	RelaxActive   = "active"
	RelaxRejected = "rejected"
	RelaxEnded    = "ended"
	RelaxExpired  = "expired"
)

// RelaxTerminal reports whether state is one a relaxation never leaves:
// rejected, ended or expired. Only then is the pending id forgotten. An
// active relaxation keeps it until a lease that carries the relaxation is
// kept, as forgetting it at the approval drops the agent back to renewing at
// half-life, and the running sandboxes would wait that long for the
// relaxation the person was told is active.
func RelaxTerminal(state string) bool {
	return state == RelaxRejected || state == RelaxEnded || state == RelaxExpired
}

// RelaxMaxTTL is the longest relaxation a request may ask for, the bound the
// deployment holds a request to. A request filed on this host and still
// pending this long after it was filed is forgotten (see PendingRelaxationAt),
// so a deployment that keeps answering pending cannot hold the agent at the
// relaxed renewal cadence forever.
const RelaxMaxTTL = 8 * time.Hour

// RelaxRule is one destination a relaxation request allows: a host or a CIDR.
type RelaxRule struct {
	Host string `json:"host,omitempty"`
	CIDR string `json:"cidr,omitempty"`
}

// RelaxMaxRoutes and RelaxMaxTools are the most routes and tools one request
// may ask for, the bounds the deployment holds a request to.
const (
	RelaxMaxRoutes = 16
	RelaxMaxTools  = 16
)

// RelaxRoute is one Brigfile route a relaxation request asks for: its row, for
// the person who decides to read, and the digest of that row, which is what a
// lease then carries.
type RelaxRoute struct {
	Row    wrap.RouteRow `json:"row"`
	Digest string        `json:"digest"`
}

// RelaxRequest is the body of a relaxation request. At most one of Lift and
// EgressAllow is set, and at least one of them, Routes and AllowTools; brig
// policy relax checks that before it sends. BrigVersion goes only with Routes
// or AllowTools: a deployment refuses a key it does not know, so a request of
// egress alone stays one that every deployment takes.
type RelaxRequest struct {
	Lift        string       `json:"lift,omitempty"`
	EgressAllow []RelaxRule  `json:"egress_allow,omitempty"`
	TTLSeconds  int          `json:"ttl_s,omitempty"`
	Reason      string       `json:"reason"`
	Routes      []RelaxRoute `json:"routes,omitempty"`
	AllowTools  []string     `json:"allow_tools,omitempty"`
	BrigVersion string       `json:"brig_version,omitempty"`
}

// RelaxationRecord is a relaxation as the deployment reports it. Its text is
// the server's, and is cleaned before it is printed.
type RelaxationRecord struct {
	ID           string       `json:"id"`
	ConnectorID  string       `json:"connector_id"`
	InvocationID string       `json:"invocation_id"`
	State        string       `json:"state"`
	Lift         string       `json:"lift"`
	EgressAllow  []RelaxRule  `json:"egress_allow"`
	Routes       []RelaxRoute `json:"routes"`
	AllowTools   []string     `json:"allow_tools"`
	TTLSeconds   int          `json:"ttl_s"`
	Reason       string       `json:"reason"`
	DecidedAs    string       `json:"decided_as"`
	DecidedAt    string       `json:"decided_at"`
	NotAfter     string       `json:"not_after"`
	EndedAt      string       `json:"ended_at"`
	EndReason    string       `json:"end_reason"`
	CreatedAt    string       `json:"created_at"`
	CanEnd       bool         `json:"can_end"`
}

// Invocation is the policy invocation the deployment ran on a request.
type Invocation struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// Filed is the answer to a relaxation request. Relaxation is nil when the
// policy denied the request.
type Filed struct {
	Relaxation *RelaxationRecord `json:"relaxation"`
	Invocation Invocation        `json:"invocation"`
}

// RelaxError is an error answer of a relaxation route, {"error":{"code",
// "message"}}. Message is the server's text, cleaned before it is printed.
type RelaxError struct {
	Status  int
	Code    string
	Message string
}

func (e *RelaxError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("the deployment refused (%s): %s", e.Code, e.Message)
	}
	if e.Code != "" {
		return fmt.Sprintf("the deployment refused (%s)", e.Code)
	}
	return fmt.Sprintf("the deployment answered with HTTP %d", e.Status)
}

// FileRelaxation files a relaxation request for the host of rec.
func FileRelaxation(ctx context.Context, deps Deps, rec HostRecord, token string, req RelaxRequest) (Filed, error) {
	var f Filed
	err := relaxCall(ctx, deps, rec, token, http.MethodPost,
		fmt.Sprintf(RelaxationsPath, url.PathEscape(rec.ConnectorID)), req, http.StatusCreated, &f)
	if err == nil && f.Relaxation == nil && f.Invocation.ID == "" {
		err = unreachable("the answer of %s names no relaxation and no invocation", rec.Deployment)
	}
	return f, err
}

// GetRelaxation reads the relaxation id of the host of rec.
func GetRelaxation(ctx context.Context, deps Deps, rec HostRecord, token, id string) (RelaxationRecord, error) {
	if !isUUID(id) {
		return RelaxationRecord{}, fmt.Errorf("%q is not a relaxation id", id)
	}
	var out struct {
		Relaxation *RelaxationRecord `json:"relaxation"`
	}
	err := relaxCall(ctx, deps, rec, token, http.MethodGet,
		fmt.Sprintf(RelaxationPath, url.PathEscape(rec.ConnectorID), url.PathEscape(id)), nil, http.StatusOK, &out)
	if err == nil && out.Relaxation == nil {
		err = unreachable("the answer of %s holds no relaxation", rec.Deployment)
	}
	if err != nil {
		return RelaxationRecord{}, err
	}
	return *out.Relaxation, nil
}

// EndRelaxation ends the relaxation id before its not_after.
func EndRelaxation(ctx context.Context, deps Deps, rec HostRecord, token, id string) (RelaxationRecord, error) {
	if !isUUID(id) {
		return RelaxationRecord{}, fmt.Errorf("%q is not a relaxation id", id)
	}
	var out struct {
		Relaxation *RelaxationRecord `json:"relaxation"`
	}
	err := relaxCall(ctx, deps, rec, token, http.MethodPost,
		fmt.Sprintf(RelaxationEndPath, url.PathEscape(id)), struct{}{}, http.StatusOK, &out)
	if err == nil && out.Relaxation == nil {
		err = unreachable("the answer of %s holds no relaxation", rec.Deployment)
	}
	if err != nil {
		return RelaxationRecord{}, err
	}
	return *out.Relaxation, nil
}

// relaxCall sends one request to a relaxation route and decodes a want answer
// into out. A 401 is ErrSignInInvalid, an error body is a *RelaxError, and a
// transport failure, a timeout or a body that does not decode is an
// ErrUnreachable. No error holds the token.
func relaxCall(ctx context.Context, deps Deps, rec HostRecord, token, method, path string, body any, want int, out any) error {
	deps = deps.withDefaults()
	if rec.Deployment == "" || rec.ConnectorID == "" {
		return unreachable("the host record names no deployment or connector")
	}
	ctx, cancel := context.WithTimeout(ctx, deps.Timeout)
	defer cancel()
	var rd io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(rec.Deployment, "/")+path, rd)
	if err != nil {
		return unreachable("the relaxation address is not valid")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "brig/"+deps.Version)
	resp, err := deps.HTTP.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return unreachable("no answer from %s within %s", rec.Deployment, deps.Timeout)
		}
		return unreachable("cannot reach %s: %s", rec.Deployment, redact(cleanTransport(err), token))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRelaxBody+1))
	if err != nil || len(raw) > maxRelaxBody {
		return unreachable("cannot read the answer of %s", rec.Deployment)
	}
	switch {
	case resp.StatusCode == want:
		if json.Unmarshal(raw, out) != nil {
			return unreachable("the answer of %s is not valid JSON", rec.Deployment)
		}
		return nil
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrSignInInvalid
	case resp.StatusCode >= 500:
		return unreachable("%s answered with HTTP %d", rec.Deployment, resp.StatusCode)
	}
	return &RelaxError{Status: resp.StatusCode, Code: errorCode(raw), Message: errorMessage(raw)}
}

// errorMessage is the message of an {"error":{"code","message"}} body, or "".
func errorMessage(raw []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	return e.Error.Message
}

// pendingRelax is what the pending file holds.
type pendingRelax struct {
	ID      string    `json:"id"`
	FiledAt time.Time `json:"filed_at"`
}

// WritePendingRelaxation keeps id as the relaxation filed on this host that
// the deployment has not decided. While it is kept, the agent renews the lease
// every minute, so an approval reaches the host within one.
func WritePendingRelaxation(stateDir, deployment, id string, now time.Time) error {
	blob, err := json.Marshal(pendingRelax{ID: id, FiledAt: now.UTC()})
	if err != nil {
		return err
	}
	path := ReportFilesFor(stateDir, deployment).RelaxPending
	return writeFileAtomic(filepath.Dir(path), path, blob)
}

// PendingRelaxation is the id WritePendingRelaxation kept, if any.
func PendingRelaxation(stateDir, deployment string) (string, bool) {
	var p pendingRelax
	if !readJSON(ReportFilesFor(stateDir, deployment).RelaxPending, &p) || !isUUID(p.ID) {
		return "", false
	}
	return p.ID, true
}

// PendingRelaxationAt is PendingRelaxation as the agent reads it at now: a
// request filed more than RelaxMaxTTL before now counts as settled, and is
// forgotten. aged reports that it was.
func PendingRelaxationAt(stateDir, deployment string, now time.Time) (id string, ok, aged bool) {
	var p pendingRelax
	if !readJSON(ReportFilesFor(stateDir, deployment).RelaxPending, &p) || !isUUID(p.ID) {
		return "", false, false
	}
	if now.Sub(p.FiledAt) > RelaxMaxTTL {
		_ = RemovePendingRelaxation(stateDir, deployment, p.ID)
		return "", false, true
	}
	return p.ID, true, false
}

// RemovePendingRelaxation forgets the pending relaxation when it is id, so a
// request filed since is kept.
func RemovePendingRelaxation(stateDir, deployment, id string) error {
	if cur, ok := PendingRelaxation(stateDir, deployment); ok && cur != id {
		return nil
	}
	return removeIfPresent(ReportFilesFor(stateDir, deployment).RelaxPending)
}
