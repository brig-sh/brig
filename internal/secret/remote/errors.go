package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// fail turns a driver's error into the error the store returns.
//
// The keyring's sentinels come back bare, as the keyring backends return
// them, so a caller's errors.Is and the messages `brig secret` builds on them
// keep working and nothing of the provider's wording is shown beside them. A
// call whose context ended returns the context's error, whatever the driver
// said, so a caller with a deadline sees the deadline.
//
// Any other error is rebuilt rather than wrapped. A driver error can quote
// what the driver sent, such as a request body that held the value, and a
// wrapped error would hand that to errors.As and to anything that prints it.
// So the store's error keeps the driver's message only after checking that
// the value it was handed, in any of the encodings a request would carry it
// in, is not in it, and it does not unwrap to the driver's error.
func (s *Store) fail(ctx context.Context, op, name string, value []byte, err error) error {
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("%s %q in the %s secret store: %w", op, name, s.driver.Kind(), ctx.Err())
	case errors.Is(err, ErrNotFound):
		return ErrNotFound
	case errors.Is(err, ErrExists):
		return ErrExists
	case errors.Is(err, ErrDamaged):
		return ErrDamaged
	}
	e := &driverError{
		op:          op,
		name:        name,
		kind:        s.driver.Kind(),
		msg:         withhold(err.Error(), value),
		unsupported: errors.Is(err, ErrUnsupported),
	}
	if e.unsupported {
		// Error puts the sentinel first, so it is not said twice.
		e.msg = strings.TrimPrefix(e.msg, ErrUnsupported.Error()+": ")
	}
	// A driver that timed out on its own deadline, rather than the caller's,
	// still reports a deadline the caller can match.
	for _, c := range []error{context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, c) {
			e.ctx = c
		}
	}
	return e
}

// driverError is a driver's failure with its message checked for the value.
// It has no Unwrap on purpose: see fail.
type driverError struct {
	op, name, kind string
	msg            string
	unsupported    bool
	ctx            error
}

func (e *driverError) Error() string {
	if e.unsupported {
		return fmt.Sprintf("%s: %s %q in the %s secret store: %s", ErrUnsupported, e.op, e.name, e.kind, e.msg)
	}
	return fmt.Sprintf("%s %q in the %s secret store: %s", e.op, e.name, e.kind, e.msg)
}

// Is matches the sentinels the driver's error matched and the store keeps.
func (e *driverError) Is(target error) bool {
	return (e.unsupported && target == ErrUnsupported) || (e.ctx != nil && target == e.ctx)
}

// withhold returns msg, or a note in its place when msg holds value in a form
// a driver would send it in. The whole message goes, not the matching bytes:
// what is left around a cut-out value can still spell part of it.
//
// An empty value has nothing to hide. A very short one matches almost any
// message, and then the message is withheld too; that costs a diagnosis, and
// leaking a value costs more.
func withhold(msg string, value []byte) string {
	if len(value) == 0 {
		return msg
	}
	for _, form := range valueForms(value) {
		if strings.Contains(msg, form) {
			return "the driver's error quoted the value and is withheld"
		}
	}
	return msg
}

// valueForms are the spellings of value that a driver's request or response,
// and so its error, is likely to hold: the bytes, base64 in its four
// alphabets, hex, a quoted string, and a JSON string.
//
// A JSON string is not a Go quoted one. encoding/json writes `&`, `<` and
// `>` as \u0026, \u003c and \u003e, and a control byte as \u00XX, so a value
// echoed from a JSON request body matched none of the other forms and stayed
// in the error. A driver may encode with HTML escaping or without it
// (json.Encoder.SetEscapeHTML(false)), so both are checked.
func valueForms(value []byte) []string {
	q := strconv.Quote(string(value))
	forms := []string{
		string(value),
		base64.StdEncoding.EncodeToString(value),
		base64.RawStdEncoding.EncodeToString(value),
		base64.URLEncoding.EncodeToString(value),
		base64.RawURLEncoding.EncodeToString(value),
		hex.EncodeToString(value),
		strings.ToUpper(hex.EncodeToString(value)),
		q[1 : len(q)-1],
	}
	if b, err := json.Marshal(string(value)); err == nil {
		forms = append(forms, string(b[1:len(b)-1]))
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(string(value)) == nil {
		// Encode ends the string with a newline after its closing quote.
		j := strings.TrimSuffix(b.String(), "\n")
		forms = append(forms, j[1:len(j)-1])
	}
	return forms
}
