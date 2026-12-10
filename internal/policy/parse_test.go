package policy

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseValidYAML(t *testing.T) {
	doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-net
  description: the agent reaches nothing outbound
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
      - host: "*.githubusercontent.com"
`
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Metadata.Name != "no-net" {
		t.Errorf("name = %q, want no-net", p.Metadata.Name)
	}
	if p.Spec.Egress.Default != "deny" {
		t.Errorf("egress.default = %q, want deny", p.Spec.Egress.Default)
	}
	if len(p.Spec.Egress.Allow) != 2 {
		t.Errorf("egress.allow has %d entries, want 2", len(p.Spec.Egress.Allow))
	}
}

func TestParseValidJSON(t *testing.T) {
	doc := `{
		"apiVersion": "brig.sh/v1alpha1",
		"kind": "Policy",
		"metadata": {"name": "no-net"},
		"spec": {"egress": {"default": "deny", "allow": [{"host": "api.anthropic.com"}]}}
	}`
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatalf("Parse: %v", err)
	}
}

// TestParseRefusesUnknownField checks that an unrecognised field -- at the
// top level or nested under egress -- fails to parse rather than being
// silently dropped.
func TestParseRefusesUnknownField(t *testing.T) {
	cases := []string{
		`
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-net
unexpected: true
spec:
  egress:
    default: deny
`,
		`
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-net
spec:
  egress:
    unexpected: true
    default: deny
`,
	}
	for _, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%q) should have refused the unrecognised field, got no error", doc)
		}
	}
}

func TestParseRefusesMisspelledField(t *testing.T) {
	doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-net
  descripton: a typo for description
spec:
  egress:
    default: deny
`
	if _, err := Parse([]byte(doc)); err == nil {
		t.Fatal("a misspelled field should be refused, not silently dropped")
	}
}

func TestParseSurfacesValidationErrors(t *testing.T) {
	doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-net
spec:
  egress:
    default: maybe
`
	_, err := Parse([]byte(doc))
	if err == nil {
		t.Fatal("expected an error for an unrecognised egress.default")
	}
	if !strings.Contains(err.Error(), "maybe") {
		t.Errorf("error %q does not name the bad value", err)
	}
}

const flatDoc = `
apiVersion: brig.sh/v1alpha1
name: locked-down
desc: only Anthropic's API and one internal range
egress:
  default: deny
  allow:
    - host: api.anthropic.com
    - cidr: 10.0.0.0/8
`

const envelopeDoc = `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: locked-down
  description: only Anthropic's API and one internal range
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
      - cidr: 10.0.0.0/8
`

// The flat form, which v0.7.0 removed, is refused with the change it needs,
// whatever else the document holds: a multi-line desc:, keys in another case,
// or a second document. An empty document and an envelope that only lacks
// kind: are refused for what they lack instead.
func TestParseRefusesTheFlatForm(t *testing.T) {
	for _, doc := range []string{
		flatDoc,
		"apiVersion: brig.sh/v1alpha1\nname: no-net\ndesc: |\n  only Anthropic's API\n\n" +
			"  and one internal range\negress:\n  default: deny\n",
		"apiVersion: brig.sh/v1alpha1\nName: locked-down\nEgress:\n  Default: deny\n",
		"apiVersion: brig.sh/v1alpha1\nname: no-net\negress:\n  default: deny\n---\nname: two\n",
		`{"apiVersion": "brig.sh/v1alpha1", "name": "no-net", "egress": {"default": "deny"}}`,
	} {
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "was removed in v0.7.0") ||
			!strings.Contains(err.Error(), "`kind: Policy` with `metadata:` and `spec:`") {
			t.Errorf("Parse(%q) = %v, want the flat-form refusal", doc, err)
		}
	}
	for _, doc := range []string{
		"",
		"apiVersion: brig.sh/v1alpha1\nmetadata: {name: a}\nspec: {egress: {default: deny}}\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || strings.Contains(err.Error(), "flat") {
			t.Errorf("Parse(%q) = %v, want a refusal that is not the flat-form one", doc, err)
		}
	}
}

func TestParseRefusesAMixOfTheTwoForms(t *testing.T) {
	for _, doc := range []string{
		// kind: makes it an envelope, where name: is unknown.
		"apiVersion: brig.sh/v1alpha1\nkind: Policy\nname: a\nspec: {egress: {default: deny}}\n",
		// spec: with no kind: is an envelope that lacks its kind.
		"apiVersion: brig.sh/v1alpha1\nname: a\nspec: {egress: {default: deny}}\n",
		// kind: with an empty value is an envelope, and is refused there.
		"apiVersion: brig.sh/v1alpha1\nkind: \"\"\nmetadata: {name: a}\nspec: {egress: {default: deny}}\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse accepted:\n%s", doc)
		}
	}
}

// A flat file in the directory is reported with the refusal and does not
// stop the envelope beside it from loading.
func TestLoadAllReportsAFlatFile(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "flat.yaml", strings.Replace(flatDoc, "locked-down", "flat", 1))
	writePolicy(t, dir, "envelope.yaml", strings.Replace(envelopeDoc, "locked-down", "envelope", 1))

	entries, err := LoadAll(dir)
	if err == nil || !strings.Contains(err.Error(), "flat.yaml: the flat policy form") {
		t.Errorf("LoadAll error = %v, want flat.yaml reported with the refusal", err)
	}
	if _, ok := entries["flat"]; ok {
		t.Error("the flat file was loaded")
	}
	if _, ok := entries["envelope"]; !ok {
		t.Errorf("the envelope file was not loaded: %+v", entries)
	}
}

// metadata.description is one line.
func TestParseRefusesAMultiLineDescription(t *testing.T) {
	envelope := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: no-net\n" +
		"  description: |\n    a\n    b\nspec:\n  egress:\n    default: deny\n"
	if _, err := Parse([]byte(envelope)); err == nil {
		t.Error("an envelope with a two-line description was accepted")
	}
}

// A file that ends in a bare --- loaded in older versions, and still does.
func TestParseLoadsAFileThatEndsInAMarker(t *testing.T) {
	want, err := Parse([]byte(envelopeDoc))
	if err != nil {
		t.Fatal(err)
	}
	for _, tail := range []string{"---\n", "---\n# more later\n"} {
		p, err := Parse([]byte(envelopeDoc + tail))
		if err != nil {
			t.Errorf("Parse refused a file that ends in %q: %v", tail, err)
			continue
		}
		if !reflect.DeepEqual(p, want) {
			t.Errorf("with a trailing %q the policy is\n%+v\nwant\n%+v", tail, p, want)
		}
	}
}

// The envelope matches keys exactly.
func TestParseRefusesAnEnvelopeKeyInAnotherCase(t *testing.T) {
	envelope := strings.Replace(envelopeDoc, "    allow:", "    Allow:", 1)
	if _, err := Parse([]byte(envelope)); err == nil {
		t.Error("an envelope with Allow: was accepted")
	}
}
