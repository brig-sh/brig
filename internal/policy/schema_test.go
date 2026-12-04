package policy

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// schemaPath is the JSON Schema an editor reads. It sits under api/ because
// it is the published shape of the document, and it is checked from here
// because a Go package under api/ could not import the checks it needs.
const schemaPath = "../../api/policy/v1alpha1/policy.schema.json"

func readSchema(t *testing.T) map[string]any {
	t.Helper()
	blob, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(blob, &schema); err != nil {
		t.Fatalf("the schema is not valid JSON: %v", err)
	}
	return schema
}

// jsonNames is the JSON field names of a struct type, sorted.
func jsonNames(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func object(t *testing.T, v any, where string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object in the schema", where)
	}
	return m
}

// The schema and the MCP types describe one document: each object's property
// names equal the JSON tags of its struct, and each refuses a key it does not
// list, as the decoder does. Only the MCP objects are pinned; routes and
// egress are typed loosely in the schema by design.
func TestThePolicySchemaMatchesTheMCPTypes(t *testing.T) {
	schema := readSchema(t)
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %v", schema["$schema"])
	}
	defs := object(t, schema["$defs"], "$defs")
	for where, c := range map[string]struct {
		node any
		typ  reflect.Type
	}{
		"mcpServer": {defs["mcpServer"], reflect.TypeOf(v1alpha1.MCPServer{})},
		"mcpTools":  {defs["mcpTools"], reflect.TypeOf(v1alpha1.MCPTools{})},
	} {
		node := object(t, c.node, where)
		props := object(t, node["properties"], where+".properties")
		var got []string
		for k := range props {
			got = append(got, k)
		}
		sort.Strings(got)
		if want := jsonNames(c.typ); !slices.Equal(got, want) {
			t.Errorf("%s: schema properties %v, Go fields %v", where, got, want)
		}
		if node["additionalProperties"] != false {
			t.Errorf("%s: additionalProperties is %v, want false", where, node["additionalProperties"])
		}
	}
	server := object(t, object(t, defs["mcpServer"], "mcpServer")["properties"], "mcpServer.properties")
	transport := object(t, server["transport"], "transport")
	if got, _ := transport["enum"].([]any); !reflect.DeepEqual(got, []any{"http"}) {
		t.Errorf("transport enum = %v, want [http]", transport["enum"])
	}
}

// A server with no tool allowlist would reach every tool, so the schema
// makes an editor flag the omission as the validator does.
func TestThePolicySchemaRequiresTools(t *testing.T) {
	defs := object(t, readSchema(t)["$defs"], "$defs")
	required, _ := object(t, defs["mcpServer"], "mcpServer")["required"].([]any)
	for _, want := range []string{"name", "tools"} {
		if !slices.Contains(required, any(want)) {
			t.Errorf("mcpServer.required = %v, missing %s", required, want)
		}
	}
	tools := object(t, object(t, defs["mcpTools"], "mcpTools")["properties"], "mcpTools.properties")
	if got := object(t, tools["allow"], "allow")["minItems"]; got != float64(1) {
		t.Errorf("mcpTools.allow.minItems = %v, want 1", got)
	}
}

// A preset sends the credential in a header, but a build may supply it, so
// the schema must not flag a preset server with no credential that the
// validator accepts.
func TestThePolicySchemaAllowsANofirePresetWithoutCredential(t *testing.T) {
	defs := object(t, readSchema(t)["$defs"], "$defs")
	branches, _ := object(t, defs["mcpServer"], "mcpServer")["oneOf"].([]any)
	for _, b := range branches {
		required, _ := object(t, b, "mcpServer.oneOf")["required"].([]any)
		if slices.Contains(required, any("preset")) && slices.Contains(required, any("credential")) {
			t.Errorf("mcpServer.oneOf branch %v requires a credential with a preset", required)
		}
	}
}

// The schema's preset list is what an editor offers, so a preset brig embeds
// that the schema leaves out would be flagged as an error in a valid file.
func TestThePolicySchemaListsTheMCPPresets(t *testing.T) {
	defs := object(t, readSchema(t)["$defs"], "$defs")
	server := object(t, object(t, defs["mcpServer"], "mcpServer")["properties"], "mcpServer.properties")
	enum, _ := object(t, server["preset"], "preset")["enum"].([]any)
	var got []string
	for _, v := range enum {
		got = append(got, v.(string))
	}
	sort.Strings(got)
	var want []string
	for _, n := range MCPPresetNames() {
		want = append(want, string(n))
	}
	if !slices.Equal(got, want) {
		t.Errorf("schema preset enum %v, embedded MCP presets %v", got, want)
	}
}

// presenceOK evaluates the presence keywords of a schema node against the set
// of keys an object holds. It knows the keywords the mcpServer branches use
// and fails on any other, so a branch it cannot read is never passed.
func presenceOK(t *testing.T, node map[string]any, has map[string]bool) bool {
	t.Helper()
	ok := true
	for k, v := range node {
		switch k {
		case "description":
		case "required":
			for _, name := range v.([]any) {
				ok = ok && has[name.(string)]
			}
		case "not":
			ok = ok && !presenceOK(t, object(t, v, "not"), has)
		case "anyOf", "oneOf":
			n := 0
			for _, b := range v.([]any) {
				if presenceOK(t, object(t, b, k), has) {
					n++
				}
			}
			ok = ok && (n == 1 || k == "anyOf" && n > 1)
		case "dependentRequired":
			for key, needs := range object(t, v, k) {
				if !has[key] {
					continue
				}
				for _, name := range needs.([]any) {
					ok = ok && has[name.(string)]
				}
			}
		default:
			t.Fatalf("the test cannot evaluate schema keyword %q", k)
		}
	}
	return ok
}

// The schema's oneOf and the Go rules decide alike which fields a server
// must, may and may not set together. Every combination of the optional
// fields is tried, each with a value the validator accepts on its own, so a
// difference is one of presence, which is all the oneOf can express.
func TestThePolicySchemaRequiresWhatTheValidatorDoes(t *testing.T) {
	defs := object(t, readSchema(t)["$defs"], "$defs")
	oneOf := map[string]any{"oneOf": object(t, defs["mcpServer"], "mcpServer")["oneOf"]}
	fields := []struct {
		key string
		set func(*v1alpha1.MCPServer)
	}{
		{"preset", func(s *v1alpha1.MCPServer) { s.Preset = v1alpha1.MCPPresetNofire }},
		{"transport", func(s *v1alpha1.MCPServer) { s.Transport = v1alpha1.MCPTransportHTTP }},
		{"url", func(s *v1alpha1.MCPServer) { s.URL = "https://mcp.example.com/mcp" }},
		{"credential", func(s *v1alpha1.MCPServer) {
			s.Credential = &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "tok"}}
		}},
		{"inject", func(s *v1alpha1.MCPServer) {
			s.Inject = &v1alpha1.Inject{Headers: &v1alpha1.HeaderInject{
				Set: []v1alpha1.Header{{Name: "Authorization", Value: "Bearer {value}"}}}}
		}},
	}
	for mask := 0; mask < 1<<len(fields); mask++ {
		s := v1alpha1.MCPServer{Name: "docs", Tools: &v1alpha1.MCPTools{Allow: []string{"a"}}}
		has := map[string]bool{"name": true, "tools": true}
		var keys []string
		for i, f := range fields {
			if mask&(1<<i) != 0 {
				f.set(&s)
				has[f.key] = true
				keys = append(keys, f.key)
			}
		}
		_, err := ExpandMCP(s)
		if schema := presenceOK(t, oneOf, has); schema != (err == nil) {
			t.Errorf("a server with %v: the schema accepts it %v, the validator says %v", keys, schema, err)
		}
	}
}
