package policy

import (
	"errors"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"sigs.k8s.io/yaml"
)

// Parse decodes and validates a policy document, in YAML or JSON.
//
// One path serves both because JSON is a subset of YAML. The decoder is
// strict: an unknown field is an error rather than something silently
// ignored, so a document that adds a field this package does not know about
// fails to parse rather than quietly losing it.
//
// A document in the flat form, which v0.7.0 removed, is refused with the
// change it needs; see refuseFlat.
func Parse(blob []byte) (Policy, error) {
	if err := refuseFlat(blob); err != nil {
		return Policy{}, err
	}
	d, err := v1alpha1.Decode(blob)
	if err != nil {
		return Policy{}, err
	}
	p := *d
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	// The routes are checked again after preset expansion, which only this
	// package can do, so a save that breaks a preset route is refused here.
	if _, err := Routes([]Policy{p}); err != nil {
		return Policy{}, err
	}
	// A server is checked after its preset expands for the same reason.
	if _, err := MCPServers([]Policy{p}); err != nil {
		return Policy{}, err
	}
	if err := refuseOwnAllow(p); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// errFlatRemoved is the refusal of a document in the flat form.
var errFlatRemoved = errors.New("the flat policy form, a document with no `kind:`, was removed in v0.7.0; " +
	"use `kind: Policy` with `metadata:` and `spec:`, and move `name:` to `metadata.name`, " +
	"`desc:` to `metadata.description` and `egress:` to `spec.egress`")

// refuseFlat refuses a document in the flat form: no kind:, metadata: or
// spec: key, which is how it differs from the envelope. An empty document,
// or one with metadata: or spec: but no kind:, is left to Decode, which
// refuses it with what it lacks.
func refuseFlat(blob []byte) error {
	var top map[string]any
	if err := yaml.Unmarshal(blob, &top); err != nil || len(top) == 0 {
		return err
	}
	for _, k := range []string{"kind", "metadata", "spec"} {
		if _, ok := top[k]; ok {
			return nil
		}
	}
	return errFlatRemoved
}
