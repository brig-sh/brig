// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// errStrict is returned by strictObject for every shape it refuses. A caller
// that reports a reason word of its own wraps this with its own sentinel, so
// the distinction between a malformed statement and a valid one is one place.
var errStrict = errors.New("the JSON object is not the shape this statement allows")

// strictObject decodes data as one JSON object whose keys are all in allowed,
// with no key seen twice and no byte after the object. It is the decode every
// statement in this package goes through: a signature is over the bytes as
// received, so a statement that re-orders, adds, drops or repeats a key is a
// different statement and must be refused rather than silently accepted. The
// standard decoder keeps the last of two equal keys and ignores trailing data;
// this does neither.
//
// The returned map holds each key's raw value for the caller to unmarshal and
// to check that every required key is present.
func strictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, errStrict
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errStrict
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, errStrict
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errStrict
		}
		if !allowed[key] {
			return nil, errStrict
		}
		if _, dup := out[key]; dup {
			return nil, errStrict
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errStrict
		}
		out[key] = raw
	}
	// The closing brace, then nothing: a second value, or any non-space byte
	// after the object, is trailing data.
	if _, err := dec.Token(); err != nil {
		return nil, errStrict
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errStrict
	}
	return out, nil
}

// decodeStrict decodes data into v when it is one strict object whose keys are
// exactly keys, each present once. It is the opening of every statement this
// package verifies: the signature is over the bytes as received, so the bytes
// must be the statement and nothing more.
func decodeStrict(data []byte, keys map[string]bool, v any) bool {
	m, err := strictObject(data, keys)
	return err == nil && len(m) == len(keys) && json.Unmarshal(data, v) == nil
}

// RefusalError is a refusal of a statement this package verifies. Reason is
// a stable word, the same across releases, for a server, a log or
// brig host verify to key on. Every refusal is a distinct value, so errors.Is
// tells them apart.
type RefusalError struct {
	Reason  string
	message string
}

func (e *RefusalError) Error() string { return e.message }

func refusal(reason, message string) *RefusalError {
	return &RefusalError{Reason: reason, message: message}
}

// NewRefusal makes a refusal for a package that checks something this one does
// not, such as the frames of a terminal, so that its callers read one error
// type for every refusal. The message must be a fixed text: it reaches logs,
// so it never holds a byte of what was refused.
func NewRefusal(reason, message string) *RefusalError { return refusal(reason, message) }
