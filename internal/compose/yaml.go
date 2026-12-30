package compose

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	// The YAML parser that sigs.k8s.io/yaml wraps, imported through the same
	// module so go.mod gains nothing. The wrapper hands back a number or a
	// boolean and not what the file says; see node.
	goyaml "sigs.k8s.io/yaml/goyaml.v2"
)

type kind int

// nullKind is the zero value because the parser does not call UnmarshalYAML
// for a null.
const (
	nullKind kind = iota
	stringKind
	numberKind
	boolKind
	mapKind
	listKind
)

// node is one value of the file, with a scalar kept as it is written.
//
// YAML 1.1 reads an unquoted 0600 as 384, 1.10 as 1.1 and yes as true. Which
// of these docker does depends on its own parser, so a value that would
// change on the way is refused where a string is wanted, and the text is what
// says that it would.
type node struct {
	kind kind
	text string
	// plain is false for a number that is not written the way it prints.
	plain  bool
	fields map[string]node
	list   []node
}

func (n *node) UnmarshalYAML(unmarshal func(any) error) error {
	var v any
	if err := unmarshal(&v); err != nil {
		return err
	}
	switch v.(type) {
	case nil:
		return nil
	case map[any]any:
		n.kind = mapKind
		if err := unmarshal(&n.fields); err != nil {
			return err
		}
		return n.merge()
	case []any:
		n.kind = listKind
		return unmarshal(&n.list)
	}
	if err := unmarshal(&n.text); err != nil {
		return err
	}
	if strings.Contains(n.text, quotedMerge) {
		return errors.New(`a value holds the text "<<:", which brig cannot tell from a YAML merge`)
	}
	switch v.(type) {
	case string:
		n.kind = stringKind
	case bool:
		n.kind = boolKind
	default:
		n.kind = numberKind
		n.plain = n.text == fmt.Sprint(v)
	}
	return nil
}

const (
	mergeKey    = "<<"
	quotedMerge = `"<<":`
)

// plainMerge finds the merge key where a mapping can hold one.
var plainMerge = regexp.MustCompile(`(?m)(^|[\s{,])<<[ \t]*:(\s|$)`)

// merge folds the mappings under << into n. A key of n itself wins, and of
// two merged mappings the earlier one does.
//
// The parser has a merge of its own, which parseYAML keeps it from seeing.
// That one lets the last key written win, so a << below the key it should
// yield to replaces its value, and in strict mode it refuses the usual form,
// a default with one key changed, as a key given twice.
func (n *node) merge() error {
	m, ok := n.fields[mergeKey]
	if !ok {
		return nil
	}
	delete(n.fields, mergeKey)
	from := []node{m}
	if m.kind == listKind {
		from = m.list
	}
	for _, f := range from {
		if f.kind != mapKind {
			return errors.New("<<: merges a value that is not a mapping")
		}
		for k, v := range f.fields {
			if _, have := n.fields[k]; !have {
				n.fields[k] = v
			}
		}
	}
	return nil
}

// maxDepth is more nesting than a compose file has. Each level is decoded
// once to see its shape and again to read it, so the depth multiplies the
// work a small file can ask for.
const maxDepth = 16

func parseYAML(blob []byte) (node, error) {
	var shape any
	if err := goyaml.Unmarshal(blob, &shape); err != nil {
		return node{}, err
	}
	if deeper(shape, maxDepth) {
		return node{}, fmt.Errorf("the compose file nests more than %d levels", maxDepth)
	}
	d := goyaml.NewDecoder(bytes.NewReader(plainMerge.ReplaceAll(blob, []byte("${1}"+quotedMerge+"${2}"))))
	d.SetStrict(true)
	var root node
	if err := d.Decode(&root); err != nil && !errors.Is(err, io.EOF) {
		return node{}, err
	}
	for {
		var more any
		switch err := d.Decode(&more); {
		case errors.Is(err, io.EOF):
			return root, nil
		case err != nil:
			return node{}, err
		case more != nil:
			return node{}, errors.New("the file holds more than one YAML document")
		}
	}
}

// escaped is an error of the YAML parser that is safe to print. The parser
// quotes the file as it is, and the file is the repository's: an escape
// sequence in it could clear the terminal, and a newline could add a line that
// reads as brig's own. The only newlines kept are the parser's.
func escaped(err error) error {
	lines := []string{err.Error()}
	var several *goyaml.TypeError
	if errors.As(err, &several) {
		lines = append([]string{"yaml: unmarshal errors:"}, several.Errors...)
	}
	for i, line := range lines {
		var b strings.Builder
		for _, c := range line {
			if unicode.IsPrint(c) {
				b.WriteRune(c)
			} else {
				b.WriteString(strings.Trim(strconv.QuoteRune(c), "'"))
			}
		}
		lines[i] = b.String()
	}
	return errors.New(strings.Join(lines, "\n  "))
}

func deeper(v any, limit int) bool {
	if limit < 0 {
		return true
	}
	switch v := v.(type) {
	case map[any]any:
		for _, item := range v {
			if deeper(item, limit-1) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if deeper(item, limit-1) {
				return true
			}
		}
	}
	return false
}
