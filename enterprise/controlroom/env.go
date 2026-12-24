package controlroom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
)

// EnvValues is a run's variables as a command delivers them: name to value.
// The values are secrets. When the map is reached through exported fields, fmt
// and log/slog print it with the values redacted, and encoding/json,
// encoding/xml and encoding/gob refuse to encode it. gob takes an empty map,
// which holds no value. Printing shows the names,
// which are not secret and tell an operator what was delivered.
//
// The redaction holds only when the value is reached through exported fields.
// fmt and slog's text handler print a value reached through an unexported
// struct field without calling its methods, so they print the secrets. Code
// must not keep a Command or EnvValues in an unexported field and then log or
// print the holder.
type EnvValues map[string]string

// redacted stands in for each value wherever the map is printed.
const redacted = "[redacted]"

// ErrEnvEncode is an attempt to encode EnvValues. There is no safe encoding:
// any that keeps the values writes the secrets out.
var ErrEnvEncode = errors.New("controlroom: env values are secret and are not encoded")

// ErrEnvMalformed is an env that is not an object of unique names to strings.
var ErrEnvMalformed = errors.New("controlroom: the command env is malformed")

// Names returns the variable names, sorted.
func (e EnvValues) Names() []string {
	names := make([]string, 0, len(e))
	for k := range e {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// String prints the names with each value redacted, in the shape fmt gives a
// map, so a log line still reads naturally.
func (e EnvValues) String() string {
	if e == nil {
		return "map[]"
	}
	var b strings.Builder
	b.WriteString("map[")
	for i, k := range e.Names() {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(redacted)
	}
	b.WriteByte(']')
	return b.String()
}

// GoString is the %#v form, values redacted.
func (e EnvValues) GoString() string {
	if e == nil {
		return "controlroom.EnvValues(nil)"
	}
	var b strings.Builder
	b.WriteString("controlroom.EnvValues{")
	for i, k := range e.Names() {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q:%q", k, redacted)
	}
	b.WriteByte('}')
	return b.String()
}

// Format handles every verb, so none falls through to fmt's map printing,
// which would print the values: %#v gives GoString, %q quotes String, and
// every other verb gives String.
func (e EnvValues) Format(f fmt.State, verb rune) {
	switch {
	case verb == 'v' && f.Flag('#'):
		_, _ = io.WriteString(f, e.GoString())
	case verb == 'q':
		_, _ = fmt.Fprintf(f, "%q", e.String())
	default:
		_, _ = io.WriteString(f, e.String())
	}
}

// LogValue keeps the values out of slog, which would otherwise print the map.
func (e EnvValues) LogValue() slog.Value { return slog.StringValue(e.String()) }

// MarshalJSON refuses: see ErrEnvEncode.
func (e EnvValues) MarshalJSON() ([]byte, error) { return nil, ErrEnvEncode }

// MarshalText refuses: see ErrEnvEncode. Without it a text encoder could
// still reach the values through the map.
func (e EnvValues) MarshalText() ([]byte, error) { return nil, ErrEnvEncode }

// GobEncode refuses a map that holds values: see ErrEnvEncode. encoding/gob
// does not use the JSON or text methods, and would otherwise write every value
// in clear. An empty map holds none and encodes as no bytes: a Command whose
// env was null has one, where gob leaves out the nil map of one with no env.
func (e EnvValues) GobEncode() ([]byte, error) {
	if len(e) > 0 {
		return nil, ErrEnvEncode
	}
	return nil, nil
}

// GobDecode takes what GobEncode writes, no bytes, and leaves the map as it is.
// Without it gob refuses to decode any Command, as a type that encodes itself
// must also decode itself. Data that holds anything did not come from
// GobEncode.
func (e *EnvValues) GobDecode(data []byte) error {
	if len(data) > 0 {
		return ErrEnvMalformed
	}
	return nil
}

// UnmarshalJSON reads the wire form, an object of name to string value. null
// leaves the map empty. A duplicate name is refused rather than letting the
// last one win, as encoding/json would: two values for one name mean the answer
// is not what the deployment meant to send. No error names a value.
//
// A receiver that already holds values is refused for the same reason.
// encoding/json matches keys without regard to case and calls this once for
// each match, so "env" and "ENV" in one command would otherwise leave only the
// second object. A caller must therefore decode into a fresh value.
func (e *EnvValues) UnmarshalJSON(data []byte) error {
	if *e != nil {
		return fmt.Errorf("%w: the env object appears more than once", ErrEnvMalformed)
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		// Empty, not nil, so that a later env key is still seen as a second
		// object.
		*e = EnvValues{}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return fmt.Errorf("%w: not an object", ErrEnvMalformed)
	}
	out := EnvValues{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return ErrEnvMalformed
		}
		name, _ := tok.(string)
		if _, dup := out[name]; dup {
			return fmt.Errorf("%w: %q is named twice", ErrEnvMalformed, name)
		}
		tok, err = dec.Token()
		if err != nil {
			return ErrEnvMalformed
		}
		value, ok := tok.(string)
		if !ok {
			return fmt.Errorf("%w: %q is not a string", ErrEnvMalformed, name)
		}
		out[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return ErrEnvMalformed
	}
	*e = out
	return nil
}
