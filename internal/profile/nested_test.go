package profile

import (
	"strings"
	"testing"
)

const nestedBase = "name: x\nimage: i\nguestHome: /home/x\nbinary: x\nmem: 1\ncpus: 1\n"

// nested and nestedImage parse, and a nestedImage that is not one image
// reference is refused at load rather than handed to the runtime.
func TestNestedFields(t *testing.T) {
	p, err := Parse([]byte(nestedBase + "nested: true\nnestedImage: localhost:5055/x:root\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Nested || p.NestedImage != "localhost:5055/x:root" {
		t.Errorf("nested %v, nestedImage %q", p.Nested, p.NestedImage)
	}
	for _, bad := range []string{`"a b"`, `"-x"`, `" i"`} {
		if _, err := Parse([]byte(nestedBase + "nestedImage: " + bad + "\n")); err == nil ||
			!strings.Contains(err.Error(), "nestedImage") {
			t.Errorf("nestedImage %s was accepted: %v", bad, err)
		}
	}
}

// The built-in claude boots the local nested image on a nested run, and is
// not itself nested: claude without the label is the ordinary run.
func TestClaudeCodeNestedImage(t *testing.T) {
	reset(t)
	p, ok := Lookup("claude-code")
	if !ok {
		t.Fatal("claude-code profile is missing")
	}
	if p.Nested || p.NestedImage != "localhost:5055/brig/claude-code-nested:root" {
		t.Errorf("claude-code: nested %v, nestedImage %q", p.Nested, p.NestedImage)
	}
}
