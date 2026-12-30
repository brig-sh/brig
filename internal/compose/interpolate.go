package compose

import (
	"errors"
	"fmt"
	"strings"
)

// maxNested bounds a default inside a default.
const maxNested = 8

// interpolate fills the variables of s from env: $VAR, ${VAR}, and the forms
// with -, ? and + that compose has. $$ is a dollar sign.
//
// A variable that is not set and has no default is an error. Compose puts an
// empty string there and prints a warning, which turns postgres:${TAG} into
// the image postgres:.
func interpolate(s string, env map[string]string) (string, error) {
	out, _, err := expand(s, env, 0, false)
	return out, err
}

// expand reads s up to its end or, inside a ${, up to the } that closes it,
// and returns what is left after that. With skip it only finds that end: the
// word of a default that is not used needs none of its variables.
func expand(s string, env map[string]string, nested int, skip bool) (out, rest string, err error) {
	if nested > maxNested {
		return "", "", fmt.Errorf("a variable nests more than %d defaults", maxNested)
	}
	var b strings.Builder
	for s != "" {
		i := strings.IndexAny(s, "$}")
		if i < 0 {
			b.WriteString(s)
			s = ""
			break
		}
		b.WriteString(s[:i])
		c := s[i]
		s = s[i+1:]
		if c == '}' {
			if nested > 0 {
				return b.String(), s, nil
			}
			b.WriteByte('}')
			continue
		}
		var v string
		switch {
		case strings.HasPrefix(s, "$"):
			v, s = "$", s[1:]
		case strings.HasPrefix(s, "{"):
			v, s, err = braced(s[1:], env, nested, skip)
		default:
			name := variable(s)
			if name == "" {
				return "", "", errors.New("a $ is not followed by a variable; write $$ for a dollar sign")
			}
			s = s[len(name):]
			v, err = lookup(name, env, skip)
		}
		if err != nil {
			return "", "", err
		}
		b.WriteString(v)
	}
	if nested > 0 {
		return "", "", errors.New("a ${ is not closed")
	}
	return b.String(), "", nil
}

// braced reads what follows a ${.
func braced(s string, env map[string]string, nested int, skip bool) (value, rest string, err error) {
	name := variable(s)
	if name == "" {
		return "", "", errors.New("a ${ is not followed by a variable name")
	}
	s = s[len(name):]
	if strings.HasPrefix(s, "}") {
		v, err := lookup(name, env, skip)
		return v, s[1:], err
	}
	set, ok := env[name]
	if strings.HasPrefix(s, ":") {
		// With the colon an empty value counts as not set.
		s, ok = s[1:], ok && set != ""
	}
	if s == "" || !strings.ContainsRune("-?+", rune(s[0])) {
		return "", "", fmt.Errorf("${%s is not closed, or uses a form other than -, ? and +", name)
	}
	op := s[0]
	used := (op == '+') == ok
	word, rest, err := expand(s[1:], env, nested+1, skip || !used)
	switch {
	case err != nil:
		return "", "", err
	case skip:
		return "", rest, nil
	case used && op == '?':
		return "", "", fmt.Errorf("variable %s is not set: %q", name, word)
	case used:
		return word, rest, nil
	case op == '+':
		return "", rest, nil
	}
	return set, rest, nil
}

func lookup(name string, env map[string]string, skip bool) (string, error) {
	v, ok := env[name]
	if !ok && !skip {
		return "", fmt.Errorf("variable %s is not set; brig reads neither your environment nor a .env file, "+
			"so set it under env in the stack or give it a default", name)
	}
	return v, nil
}

// IsVariable reports whether s is a name a ${VAR} can have.
func IsVariable(s string) bool { return s != "" && variable(s) == s }

// variable returns the variable name s starts with.
func variable(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || i > 0 && '0' <= c && c <= '9' {
			continue
		}
		return s[:i]
	}
	return s
}
