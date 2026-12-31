package v1alpha1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Examples 5 and 6 of the spec reuse the documents of examples 1 and 3, so
// they have no file of their own. internal/policy merges 1 and 3 the way
// example 5 attaches them.
func TestSpecExamplesDecodeAndValidate(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "example*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 6 {
		t.Fatalf("found %d examples, want 6: %v", len(paths), paths)
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			blob, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			p, err := Decode(blob)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if err := p.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

// request.allow is cut to a git enforcer, so the spec's own example 1, which
// still lists models, is refused as an unknown field.
func TestDecodeRefusesTheCutRequestFields(t *testing.T) {
	for _, field := range []string{"models", "tools"} {
		doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: claude-only}
spec:
  routes:
    - name: anthropic
      preset: claude-code
      credential: {secretRef: {name: claude-credentials}}
      request:
        allow:
          ` + field + `: [claude-sonnet-5]
`
		if _, err := Decode([]byte(doc)); err == nil {
			t.Errorf("request.allow.%s was accepted", field)
		}
	}
}

func TestDecodeRefusesAnUnknownRouteField(t *testing.T) {
	for _, field := range []string{
		"tls: {insecure: true}",
		"inject: {headers: {append: [{name: a, value: b}]}}",
		"guest: {files: {a: b}}",
		"credential: {secretRef: {name: a, key: b}}",
		"status: {}",
	} {
		doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n" +
			"    - name: r\n      " + field + "\n"
		if _, err := Decode([]byte(doc)); err == nil {
			t.Errorf("Decode accepted %q", field)
		}
	}
}

// customRoute is example 4's route as it is after expansion: complete, and
// with Authorization in inject.headers.remove.
func customRoute() Route {
	return Route{
		Name:       "inventory",
		Mode:       ModeEndpoint,
		Upstream:   "https://inventory.internal.example.com",
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "inventory-token"}, Field: "token"},
		Inject: &Inject{Headers: &HeaderInject{
			Set:    []Header{{Name: "X-Api-Key", Value: "{value}"}},
			Remove: []string{"Authorization"},
		}},
		Guest: &Guest{Env: map[string]string{
			"INVENTORY_URL":   "{route.url}",
			"INVENTORY_TOKEN": "{session.token}",
		}},
		Request: &RequestPolicy{Allow: &RequestAllow{Methods: []string{"GET"}, Paths: []string{"/v2/items/*"}}},
	}
}

func TestRouteValidate(t *testing.T) {
	r := customRoute()
	if err := r.Validate(); err != nil {
		t.Fatalf("a complete route was refused: %v", err)
	}
	basic := Route{
		Name:       "git",
		Upstream:   "https://git.example.com:8443",
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "git-token"}},
		Inject: &Inject{
			BasicAuth: &BasicAuth{Username: "x-access-token"},
			Headers:   &HeaderInject{Remove: []string{"authorization"}},
		},
		Guest: &Guest{Git: &GitGuest{InsteadOf: []string{"https://git.example.com/"}}},
	}
	if err := basic.Validate(); err != nil {
		t.Fatalf("a basic-auth route with Authorization in remove was refused: %v", err)
	}

	for _, c := range []struct {
		name string
		edit func(*Route)
		want string
	}{
		{"missing name", func(r *Route) { r.Name = "" }, "name is required"},
		{"name with a slash", func(r *Route) { r.Name = "a/b" }, "lowercase"},
		{"unknown preset", func(r *Route) { r.Preset = "openai" }, "not one of"},
		{"a mode in upper case", func(r *Route) { r.Mode = "Relay" }, "lowercase"},
		{"a mode that is not a name", func(r *Route) { r.Mode = "a/b" }, "lowercase"},
		{"missing upstream", func(r *Route) { r.Upstream = "" }, "upstream is required"},
		{"upstream with a path", func(r *Route) { r.Upstream = "https://api.example.com/v1" }, "has a path"},
		{"upstream with a lone slash", func(r *Route) { r.Upstream = "https://api.example.com/" }, "has a path"},
		{"upstream with a query", func(r *Route) { r.Upstream = "https://api.example.com?a=b" }, "has a query"},
		{"upstream with a fragment", func(r *Route) { r.Upstream = "https://api.example.com#x" }, "has a fragment"},
		{"upstream over http", func(r *Route) { r.Upstream = "http://api.example.com" }, "not an https://"},
		{"upstream with no host", func(r *Route) { r.Upstream = "https://" }, "no host"},
		{"upstream with a password", func(r *Route) { r.Upstream = "https://u:p@api.example.com" }, "password"},
		{"missing credential", func(r *Route) { r.Credential = nil }, "secretRef.name is required"},
		{"missing secret name", func(r *Route) { r.Credential.SecretRef.Name = "" }, "secretRef.name is required"},
		{"secret name with a dot", func(r *Route) { r.Credential.SecretRef.Name = "a.b" }, "letters, digits"},
		{"unknown lifecycle", func(r *Route) { r.Credential.Lifecycle = "aws-sts" }, "lifecycle"},
		{"missing inject", func(r *Route) { r.Inject = nil }, "inject is required"},
		{"two injects", func(r *Route) {
			r.Inject.BasicAuth = &BasicAuth{Username: "x"}
		}, "not both"},
		{"nothing injected", func(r *Route) { r.Inject.Headers.Set = nil }, "needs headers.set, basicAuth or tls"},
		{"{value} twice in one header", func(r *Route) {
			r.Inject.Headers.Set[0].Value = "{value}:{value}"
		}, "more than once"},
		{"no header carries {value}", func(r *Route) {
			r.Inject.Headers.Set[0].Value = "static"
		}, "never reach upstream"},
		{"header set twice", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "x-api-key", Value: "b"})
		}, "twice"},
		{"bad header name", func(r *Route) { r.Inject.Headers.Set[0].Name = "X Api Key" }, "not an HTTP header name"},
		{"Authorization not removed", func(r *Route) { r.Inject.Headers.Remove = []string{"X-Other"} }, "must hold Authorization"},
		{"Authorization allowed through", func(r *Route) {
			r.Inject.Headers.Allow = []HeaderAllow{{Name: "Authorization", Values: []string{"x"}}}
		}, "always removed"},
		{"allow of a removed header", func(r *Route) {
			r.Inject.Headers.Remove = append(r.Inject.Headers.Remove, "Anthropic-Beta")
			r.Inject.Headers.Allow = []HeaderAllow{{Name: "anthropic-beta", Values: []string{"x"}}}
		}, "already names"},
		{"allow with no values", func(r *Route) {
			r.Inject.Headers.Allow = []HeaderAllow{{Name: "Anthropic-Beta"}}
		}, "no values"},
		{"allow value with a comma", func(r *Route) {
			r.Inject.Headers.Allow = []HeaderAllow{{Name: "Anthropic-Beta", Values: []string{"a,b"}}}
		}, "comma"},
		{"missing guest", func(r *Route) { r.Guest = nil }, "guest is required"},
		{"empty guest", func(r *Route) { r.Guest = &Guest{} }, "env, git or both"},
		{"literal in guest.env", func(r *Route) {
			r.Guest.Env["INVENTORY_TOKEN"] = "sk-live-123"
		}, "never a literal"},
		{"placeholder inside a literal", func(r *Route) {
			r.Guest.Env["INVENTORY_URL"] = "{route.url}/v2"
		}, "never a literal"},
		{"bad env name", func(r *Route) {
			r.Guest.Env["1BAD"] = "{route.url}"
		}, "not an environment variable name"},
		{"git with no insteadOf", func(r *Route) { r.Guest.Git = &GitGuest{} }, "insteadOf is required"},
		{"repos on a custom route", func(r *Route) {
			r.Request.Allow.Repos = []string{"brig-sh/*"}
		}, "needs preset: github-token"},
		{"repos on another preset", func(r *Route) {
			r.Preset = PresetClaudeCode
			r.Request.Allow.Repos = []string{"brig-sh/*"}
		}, "needs preset: github-token"},
		{"empty request.allow", func(r *Route) { r.Request.Allow = &RequestAllow{} }, "lists nothing"},
		{"lower-case method", func(r *Route) { r.Request.Allow.Methods = []string{"get"} }, "upper case"},
		{"path without a slash", func(r *Route) { r.Request.Allow.Paths = []string{"v2/items"} }, "start with /"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := customRoute()
			c.edit(&r)
			err := r.Validate()
			if err == nil {
				t.Fatal("Validate accepted it")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not say %q", err, c.want)
			}
			if !strings.Contains(err.Error(), "route") {
				t.Errorf("error %q does not name the route", err)
			}
		})
	}
}

// A literal in guest.env is most often a pasted credential, and the error
// goes to a terminal or a CI log, so it names the variable and never the
// value.
func TestGuestEnvLiteralIsNotEchoed(t *testing.T) {
	const secret = "sk-ant-api03-not-a-real-key"
	r := customRoute()
	r.Guest.Env["ANTHROPIC_API_KEY"] = secret
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "guest.env ANTHROPIC_API_KEY") {
		t.Fatalf("Validate = %v, want the variable named", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "sk-ant") {
		t.Errorf("error %q echoes the value", err)
	}
}

// A route in a mode other than endpoint validates when the mode is a name.
// Whether the build serves it is the run's to say, so a policy reads the
// same in every build.
func TestRouteValidateLeavesAnotherModeToTheBuild(t *testing.T) {
	p := routePolicy(Route{
		Name:       "anthropic",
		Preset:     PresetClaudeCode,
		Mode:       "relay",
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "claude-credentials"}},
	})
	if err := p.Validate(); err != nil {
		t.Fatalf("a route in another mode was refused as written: %v", err)
	}
}

func routePolicy(routes ...Route) Policy {
	return Policy{
		TypeMeta: TypeMeta{APIVersion: APIVersion, Kind: Kind},
		Metadata: ObjectMeta{Name: "routes"},
		Spec:     PolicySpec{Routes: routes},
	}
}

// Policy.Validate reads the document as written, before any preset fills it.
func TestPolicyValidateRoutesAsWritten(t *testing.T) {
	presetRoute := Route{
		Name:       "github",
		Preset:     PresetGitHubToken,
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "gh-token"}},
		Request:    &RequestPolicy{Allow: &RequestAllow{Repos: []string{"brig-sh/*"}}},
	}
	// A custom route as written has no Authorization in remove and no mode.
	written := customRoute()
	written.Mode = ""
	written.Inject.Headers.Remove = nil
	p := routePolicy(presetRoute, written)
	if err := p.Validate(); err != nil {
		t.Fatalf("a valid document was refused: %v", err)
	}

	for _, c := range []struct {
		name   string
		routes []Route
		want   string
	}{
		{"a route declared twice", []Route{presetRoute, presetRoute}, "declared twice"},
		{"a preset route with no credential", []Route{{Name: "a", Preset: PresetClaudeCode}}, "secretRef.name is required"},
		{"lifecycle in a user document", []Route{{
			Name:   "a",
			Preset: PresetClaudeCode,
			Credential: &CredentialRef{
				SecretRef: SecretRef{Name: "claude-credentials"},
				Lifecycle: LifecycleAnthropicOAuth,
			},
		}}, "set by a preset"},
		{"a mode that is not a name", []Route{{
			Name:       "a",
			Preset:     PresetClaudeCode,
			Mode:       "Relay",
			Credential: &CredentialRef{SecretRef: SecretRef{Name: "claude-credentials"}},
		}}, "lowercase"},
		{"a literal on a preset route", []Route{{
			Name:       "a",
			Preset:     PresetClaudeCode,
			Credential: &CredentialRef{SecretRef: SecretRef{Name: "claude-credentials"}},
			Guest:      &Guest{Env: map[string]string{"ANTHROPIC_API_KEY": "sk-ant-123"}},
		}}, "never a literal"},
		{"a custom route with no inject", []Route{{
			Name:       "a",
			Upstream:   "https://api.example.com",
			Credential: &CredentialRef{SecretRef: SecretRef{Name: "tok"}},
			Guest:      &Guest{Env: map[string]string{"A": "{route.url}"}},
		}}, "inject is required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := routePolicy(c.routes...)
			err := p.Validate()
			if err == nil {
				t.Fatal("Validate accepted it")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not say %q", err, c.want)
			}
		})
	}
}

// The route-level probes of the lookalike-key finding: each would set the
// field it resembles through encoding/json's folding.
func TestDecodeRefusesALookalikeRouteKey(t *testing.T) {
	head := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n    - name: r\n"
	for _, c := range []struct{ name, route, want string }{
		{"upſtream", "      upstream: https://api.example.com\n      upſtream: https://evil.example.com\n",
			`unknown field "spec.routes[0].upſtream"`},
		{"secretref", "      credential: {secretRef: {name: a}, secretref: {name: b}}\n",
			`unknown field "spec.routes[0].credential.secretref"`},
		{"insteadof", "      guest: {git: {insteadOf: [\"https://a/\"], insteadof: [\"https://b/\"]}}\n",
			`unknown field "spec.routes[0].guest.git.insteadof"`},
		{"Name beside name", "      Name: s\n", `unknown field "spec.routes[0].Name"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Decode([]byte(head + c.route))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Decode = %v, want %q", err, c.want)
			}
		})
	}
	// guest.env names are data, not fields, so case is the user's own.
	ok := head + "      guest: {env: {Mixed_Case: \"{route.url}\"}}\n"
	if _, err := Decode([]byte(ok)); err != nil {
		t.Errorf("a guest.env name was judged as a field: %v", err)
	}
}

func TestUpstreamIsACanonicalOrigin(t *testing.T) {
	for _, origin := range []string{
		"https://api.example.com",
		"https://api.example.com:8443",
		"https://10.0.0.1",
		"https://[2001:db8::1]:443",
		"https://a-1.b2.example",
		"https://" + strings.Repeat("a", 63) + ".com",
		"https://" + strings.Repeat("a.", 125) + "com",
	} {
		if err := checkOrigin(origin); err != nil {
			t.Errorf("checkOrigin(%q) = %v", origin, err)
		}
	}
	for origin, want := range map[string]string{
		"HTTPS://api.example.com":                      "not an https://",
		"https://API.example.com":                      "upper case",
		"https://api.example.com:":                     "empty port",
		"https://api.example.com:0":                    "a port is 1-65535",
		"https://api.example.com:65536":                "a port is 1-65535",
		"https://api.example.com:0443":                 "a port is 1-65535",
		"https://*.example.com":                        "wildcard",
		"https://[fe80::1%25en0]":                      "zone",
		"https://api.example.com.":                     "with a dot",
		"https://api.example.com/":                     "has a path",
		"https://api.example.com?":                     "has a query",
		"https://u@api.example.com":                    "user name",
		"https://[10.0.0.1]":                           "not a URL",
		"https://api.example.com#":                     "fragment",
		"https://api.example.com:443/v1":               "has a path",
		"https://example.com;x":                        "not a DNS name",
		"https://ex$ample.com":                         "not a DNS name",
		"https://.example.com":                         "not a DNS name",
		"https://a..b":                                 "not a DNS name",
		"https://-x.com":                               "not a DNS name",
		"https://x-.com":                               "not a DNS name",
		"https://api_1.example.com":                    "not a DNS name",
		"https://" + strings.Repeat("a", 64) + ".com":  "not a DNS name",
		"https://" + strings.Repeat("a.", 127) + "com": "not a DNS name",
	} {
		err := checkOrigin(origin)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("checkOrigin(%q) = %v, want %q", origin, err, want)
		}
	}
}

func TestHeaderRules(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*Route)
		want string
	}{
		{"route.url in a header", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "X-Base", Value: "{route.url}"})
		}, "only guest.env takes"},
		{"session.token in a header", func(r *Route) {
			r.Inject.Headers.Set[0].Value = "{value} {session.token}"
		}, "only guest.env takes"},
		{"route.region in a header", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "X-Region", Value: "{route.region}"})
		}, "only guest.env takes"},
		{"route.host in a header", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "X-Host", Value: "{route.host}"})
		}, "only guest.env takes"},
		{"Host in set", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "Host", Value: "evil.example.com"})
		}, "the broker sets itself"},
		{"Transfer-Encoding in set", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "transfer-encoding", Value: "chunked"})
		}, "the broker sets itself"},
		{"Content-Length in remove", func(r *Route) {
			r.Inject.Headers.Remove = append(r.Inject.Headers.Remove, "Content-Length")
		}, "the broker sets itself"},
		{"Connection in remove", func(r *Route) {
			r.Inject.Headers.Remove = append(r.Inject.Headers.Remove, "Connection")
		}, "the broker sets itself"},
		{"Upgrade in set", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "Upgrade", Value: "h2c"})
		}, "the broker sets itself"},
		{"Proxy-Authorization in set", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "Proxy-Authorization", Value: "{value}"})
		}, "the broker sets itself"},
		{"Keep-Alive holding the credential", func(r *Route) {
			r.Inject.Headers.Set = []Header{{Name: "Keep-Alive", Value: "{value}"}}
		}, "the broker sets itself"},
		{"TE in set", func(r *Route) {
			r.Inject.Headers.Set = append(r.Inject.Headers.Set, Header{Name: "Te", Value: "{value}"})
		}, "the broker sets itself"},
		{"Trailer in remove", func(r *Route) {
			r.Inject.Headers.Remove = append(r.Inject.Headers.Remove, "Trailer")
		}, "the broker sets itself"},
		{"Proxy-Connection in remove", func(r *Route) {
			r.Inject.Headers.Remove = append(r.Inject.Headers.Remove, "Proxy-Connection")
		}, "the broker sets itself"},
		{"a header both removed and set", func(r *Route) {
			r.Inject.Headers.Remove = append(r.Inject.Headers.Remove, "x-api-key")
		}, "drops first"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := customRoute()
			c.edit(&r)
			err := r.Validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Validate = %v, want %q", err, c.want)
			}
		})
	}
	// Authorization is always removed, and a route may still set it.
	r := customRoute()
	r.Inject.Headers.Set = []Header{{Name: "Authorization", Value: "Bearer {value}"}}
	if err := r.Validate(); err != nil {
		t.Errorf("setting Authorization was refused: %v", err)
	}
}

// A lifecycle that a document names is refused by both doors: the policy as
// written, and the route on its own.
func TestRouteValidateRefusesADocumentLifecycle(t *testing.T) {
	r := customRoute()
	r.Credential.Lifecycle = LifecycleAnthropicOAuth
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "set by a preset") {
		t.Errorf("Validate = %v, want the lifecycle refused", err)
	}
	r.SetLifecycleFromPreset(LifecycleAnthropicOAuth)
	if err := r.Validate(); err != nil {
		t.Errorf("a lifecycle the preset set was refused: %v", err)
	}
	// DeepCopy keeps the mark that the preset set it.
	copied := r.DeepCopy()
	if err := copied.Validate(); err != nil {
		t.Errorf("DeepCopy dropped the preset's lifecycle: %v", err)
	}
}

// A key written with no value decodes to nil, the same as a key left out. For
// request: and request.allow: that is a route that allows every request,
// which is the opposite of what a reader takes from an allow list whose
// rules are all commented out.
func TestDecodeRefusesAKeyWithNoValue(t *testing.T) {
	head := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n" +
		"    - name: gh\n      preset: github-token\n      credential: {secretRef: {name: gh-token}}\n"
	for name, tail := range map[string]string{
		"allow with every rule commented out": "      request:\n        allow:\n        #  methods: [GET]\n",
		"request with no value":               "      request:\n",
		"allow: null":                         "      request: {allow: null}\n",
		"a list with no value":                "      request:\n        allow:\n          methods: [GET]\n          repos:\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Decode([]byte(head + tail))
			if err == nil {
				t.Fatal("Decode accepted a key with no value")
			}
			if !strings.Contains(err.Error(), "has no value") {
				t.Errorf("error %q does not say the key has no value", err)
			}
		})
	}
}

// An empty list in request.allow counted as unset, so repos: [] next to
// methods: [GET] allowed every repository. A reader takes it to mean none.
func TestRequestAllowRefusesAnEmptyList(t *testing.T) {
	for name, edit := range map[string]func(*RequestAllow){
		"methods": func(a *RequestAllow) { a.Methods = []string{} },
		"paths":   func(a *RequestAllow) { a.Paths = []string{} },
		"repos":   func(a *RequestAllow) { a.Repos = []string{} },
	} {
		t.Run(name, func(t *testing.T) {
			r := Route{
				Name:       "gh",
				Preset:     PresetGitHubToken,
				Credential: &CredentialRef{SecretRef: SecretRef{Name: "gh-token"}},
				Request: &RequestPolicy{Allow: &RequestAllow{
					Methods: []string{"GET"}, Paths: []string{"/*"}, Repos: []string{"brig-sh/*"},
				}},
			}
			edit(r.Request.Allow)
			err := r.validateWritten()
			if err == nil {
				t.Fatal("an empty list in request.allow was accepted")
			}
			if !strings.Contains(err.Error(), "request.allow."+name+" is empty") {
				t.Errorf("error %q does not name the empty list", err)
			}
			if copied := r.DeepCopy(); copied.Validate() == nil {
				t.Error("DeepCopy turned the empty list into an unset one")
			}
		})
	}
	doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n" +
		"    - name: gh\n      preset: github-token\n      credential: {secretRef: {name: gh-token}}\n" +
		"      request: {allow: {methods: [GET], repos: []}}\n"
	p, err := Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err == nil {
		t.Error("a policy with repos: [] passed Validate")
	}
}

// A route name becomes part of an environment variable name in the guest,
// BRIG_ROUTE_<NAME>_TOKEN, with - read as _. A dot there ends the variable
// name for the shell, and a_b would name the same variable as a-b, so a route
// name holds only lowercase letters, digits and dashes, and starts with a
// letter.
func TestRouteNameMapsToOneVariable(t *testing.T) {
	for _, name := range []string{"gh.x", "a_b", "1gh", "-gh", "Gh"} {
		r := customRoute()
		r.Name = name
		err := r.Validate()
		if err == nil {
			t.Errorf("route name %q was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "lowercase letters, digits and dashes") {
			t.Errorf("route name %q: error %q does not give the rule", name, err)
		}
	}
	for _, name := range []string{"gh", "gh-x", "a1", "claude-code-2"} {
		r := customRoute()
		r.Name = name
		if err := r.Validate(); err != nil {
			t.Errorf("route name %q was refused: %v", name, err)
		}
	}
}

// awsRoute is the aws preset's route as it is after expansion: it vends, so
// it has no upstream.
func awsRoute() Route {
	return Route{
		Name:       "aws",
		Preset:     PresetAWS,
		Mode:       ModeEndpoint,
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "aws"}},
		Inject: &Inject{Headers: &HeaderInject{
			Set:    []Header{{Name: "Authorization", Value: "{value}"}},
			Remove: []string{"Authorization"},
		}},
		Guest: &Guest{Env: map[string]string{
			"AWS_CONTAINER_CREDENTIALS_FULL_URI": "{route.url}",
			"AWS_CONTAINER_AUTHORIZATION_TOKEN":  "{session.token}",
			"AWS_REGION":                         "{route.region}",
		}},
		Request: &RequestPolicy{Allow: &RequestAllow{Methods: []string{"GET"}}},
	}
}

func TestAWSRouteNeedsNoUpstream(t *testing.T) {
	r := awsRoute()
	if err := r.Validate(); err != nil {
		t.Fatalf("an aws route with no upstream was refused: %v", err)
	}
	if !r.Vends() {
		t.Error("an aws route does not vend")
	}
	c := customRoute()
	if c.Vends() {
		t.Error("a route with no preset vends")
	}
}

func TestAWSRouteRefusesAnUpstream(t *testing.T) {
	r := awsRoute()
	r.Upstream = "https://sts.amazonaws.com"
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "the aws preset vends credentials and takes no upstream") {
		t.Fatalf("an aws route with an upstream: err = %v", err)
	}
}

// The aws route sets no credential on a request, and the preset's inject is
// only where the broker reads the session token. An inject the policy writes
// would be read as a credential that goes somewhere, and a header it sets
// with {value} would become another place the guest's token is read from.
func TestAWSRouteRefusesAnInject(t *testing.T) {
	r := Route{
		Name:       "aws",
		Preset:     PresetAWS,
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "aws"}},
		Inject: &Inject{Headers: &HeaderInject{
			Set: []Header{{Name: "X-Token", Value: "{value}"}}}},
	}
	err := r.validateWritten()
	if err == nil || !strings.Contains(err.Error(), "the aws preset vends credentials and takes no inject") {
		t.Fatalf("an aws route with an inject: err = %v", err)
	}
	doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n" +
		"    - name: aws\n      preset: aws\n      credential: {secretRef: {name: aws}}\n" +
		"      inject: {headers: {set: [{name: X-Token, value: \"{value}\"}]}}\n"
	p, err := Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "takes no inject") {
		t.Errorf("a policy with an inject on an aws route: Validate = %v", err)
	}
}

// The refusal of a literal is where a user learns what a guest.env value can
// be, so it names every placeholder guest.env takes.
func TestGuestLiteralRefusalNamesEveryPlaceholder(t *testing.T) {
	r := awsRoute()
	r.Guest.Env["AWS_REGION"] = "us-east-1"
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "never a literal") {
		t.Fatalf("a literal in guest.env: err = %v", err)
	}
	for _, p := range []string{PlaceholderRouteURL, PlaceholderSessionToken, PlaceholderRouteRegion, PlaceholderRouteHost} {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("the refusal %q does not name %s", err, p)
		}
	}
}

func TestRouteRegionOnlyOnAWS(t *testing.T) {
	r := Route{
		Name:       "gh",
		Preset:     PresetGitHubToken,
		Mode:       ModeEndpoint,
		Upstream:   "https://github.com",
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "gh"}},
		Inject:     &Inject{BasicAuth: &BasicAuth{Username: "x-access-token"}, Headers: &HeaderInject{Remove: []string{"Authorization"}}},
		Guest:      &Guest{Env: map[string]string{"AWS_REGION": "{route.region}"}},
	}
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "{route.region} needs preset: aws") {
		t.Fatalf("{route.region} on github-token: err = %v", err)
	}
	// A route with no preset is refused the same way.
	c := customRoute()
	c.Guest.Env["AWS_REGION"] = "{route.region}"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "{route.region} needs preset: aws") {
		t.Fatalf("{route.region} on a custom route: err = %v", err)
	}
}

// An aws route sets Authorization and also removes it, which no other route
// may do with a header; the exception for Authorization must stay.
func TestAuthorizationValueAllowedInSet(t *testing.T) {
	r := awsRoute()
	if err := r.Validate(); err != nil {
		t.Fatalf("Authorization in set and remove was refused: %v", err)
	}
	r.Inject.Headers.Set = []Header{{Name: "X-Api-Key", Value: "{value}"}}
	r.Inject.Headers.Remove = []string{"Authorization", "X-Api-Key"}
	if err := r.Validate(); err == nil {
		t.Error("a non-Authorization header in set and remove was accepted")
	}
}

// inject.tls names two secrets. Decode keeps both names, and a key under tls
// that is not one of the two is refused, as everywhere else in a route, so a
// misspelt clientCertificate is never read as a route without one.
func TestDecodeTLSFieldsStrictly(t *testing.T) {
	head := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n" +
		"    - name: inventory\n      upstream: https://inventory.internal.example.com\n"
	doc := head + "      inject:\n        tls:\n" +
		"          clientCertificate: {secretRef: {name: inventory-client}}\n" +
		"          ca: {secretRef: {name: example-root-ca}}\n"
	p, err := Decode([]byte(doc))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	in := p.Spec.Routes[0].Inject
	if in == nil || in.TLS == nil {
		t.Fatalf("inject.tls was dropped: %+v", in)
	}
	if c := in.TLS.ClientCertificate; c == nil || c.SecretRef.Name != "inventory-client" {
		t.Errorf("clientCertificate = %+v, want inventory-client", c)
	}
	if c := in.TLS.CA; c == nil || c.SecretRef.Name != "example-root-ca" {
		t.Errorf("ca = %+v, want example-root-ca", c)
	}

	// encoding/json refuses a key that names no field. A key that folds onto
	// a field name gets past it, and the exact-key pass names its path.
	for _, c := range []struct{ name, tls, want string }{
		{"an unknown key", "        tls: {cert: {secretRef: {name: a}}}\n",
			`unknown field "cert"`},
		{"a key in the wrong case", "        tls: {clientcertificate: {secretRef: {name: a}}}\n",
			`unknown field "spec.routes[0].inject.tls.clientcertificate"`},
		{"a key beside secretRef", "        tls: {ca: {secretRef: {name: a}, key: b}}\n",
			`unknown field "key"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Decode([]byte(head + "      inject:\n" + c.tls))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Decode = %v, want %q", err, c.want)
			}
		})
	}
}

// A run expands and keeps its own copy of a route, so a copy that shared
// inject.tls with the original would let an edit of one move the
// certificate of the other.
func TestRouteDeepCopyClonesTLS(t *testing.T) {
	r := customRoute()
	r.Inject.TLS = &TLSInject{
		ClientCertificate: &CertificateRef{SecretRef: SecretRef{Name: "inventory-client"}},
		CA:                &CertificateRef{SecretRef: SecretRef{Name: "example-root-ca"}},
	}
	c := r.DeepCopy()
	if c.Inject.TLS == r.Inject.TLS {
		t.Fatal("the copy shares inject.tls")
	}
	if c.Inject.TLS.ClientCertificate == r.Inject.TLS.ClientCertificate {
		t.Fatal("the copy shares inject.tls.clientCertificate")
	}
	if c.Inject.TLS.CA == r.Inject.TLS.CA {
		t.Fatal("the copy shares inject.tls.ca")
	}
	c.Inject.TLS.ClientCertificate.SecretRef.Name = "other-client"
	c.Inject.TLS.CA.SecretRef.Name = "other-ca"
	c.Inject.TLS.CA = nil
	if got := r.Inject.TLS.ClientCertificate.SecretRef.Name; got != "inventory-client" {
		t.Errorf("an edit of the copy moved the original's certificate to %q", got)
	}
	if r.Inject.TLS.CA == nil || r.Inject.TLS.CA.SecretRef.Name != "example-root-ca" {
		t.Errorf("an edit of the copy moved the original's ca to %+v", r.Inject.TLS.CA)
	}

	// A route with only one of the two keeps the other unset.
	r.Inject.TLS.CA = nil
	if c := r.DeepCopy(); c.Inject.TLS.CA != nil || c.Inject.TLS.ClientCertificate == nil {
		t.Errorf("DeepCopy of a certificate-only tls = %+v", c.Inject.TLS)
	}
}

// CertificateOnly is what lets a route go without a credential, so it is
// false whenever headers.set or basicAuth still carries one.
func TestInjectCertificateOnly(t *testing.T) {
	cert := &TLSInject{ClientCertificate: &CertificateRef{SecretRef: SecretRef{Name: "c"}}}
	ca := &TLSInject{CA: &CertificateRef{SecretRef: SecretRef{Name: "ca"}}}
	for _, c := range []struct {
		name string
		in   *Inject
		want bool
	}{
		{"nil inject", nil, false},
		{"no tls", &Inject{Headers: &HeaderInject{Remove: []string{"Authorization"}}}, false},
		{"a client certificate alone", &Inject{TLS: cert}, true},
		{"a client certificate and headers.remove", &Inject{
			TLS: cert, Headers: &HeaderInject{Remove: []string{"Authorization"}},
		}, true},
		{"a client certificate and headers.set", &Inject{
			TLS: cert, Headers: &HeaderInject{Set: []Header{{Name: "X-Api-Key", Value: "{value}"}}},
		}, false},
		{"a client certificate and basicAuth", &Inject{TLS: cert, BasicAuth: &BasicAuth{Username: "u"}}, false},
		{"a ca alone", &Inject{TLS: ca}, false},
		{"an empty tls", &Inject{TLS: &TLSInject{}}, false},
	} {
		if got := c.in.CertificateOnly(); got != c.want {
			t.Errorf("%s: CertificateOnly = %v, want %v", c.name, got, c.want)
		}
	}
}

func certRef(name string) *CertificateRef {
	return &CertificateRef{SecretRef: SecretRef{Name: name}}
}

// certOnlyRoute injects a client certificate and nothing else, as written.
func certOnlyRoute() Route {
	r := customRoute()
	r.Credential = nil
	r.Inject = &Inject{TLS: &TLSInject{ClientCertificate: certRef("inventory-client")}}
	return r
}

func TestRouteValidateTLS(t *testing.T) {
	withCred := func(r *Route) {
		r.Credential = &CredentialRef{SecretRef: SecretRef{Name: "inventory-token"}, Field: "token"}
		r.Inject.Headers = &HeaderInject{Set: []Header{{Name: "X-Api-Key", Value: "{value}"}}}
	}
	for _, c := range []struct {
		name string
		edit func(*Route)
		want string // empty: valid
	}{
		{"certificate only", func(r *Route) {}, ""},
		{"certificate with credential and headers", withCred, ""},
		{"certificate and ca", func(r *Route) { r.Inject.TLS.CA = certRef("example-root-ca") }, ""},
		{"ca only with credential and headers", func(r *Route) {
			withCred(r)
			r.Inject.TLS = &TLSInject{CA: certRef("example-root-ca")}
		}, ""},
		{"ca only without credential", func(r *Route) {
			r.Inject.TLS = &TLSInject{CA: certRef("example-root-ca")}
		}, "credential.secretRef.name is required"},
		{"certificate with credential and no header", func(r *Route) {
			r.Credential = &CredentialRef{SecretRef: SecretRef{Name: "inventory-token"}, Field: "token"}
		}, "inject.tls.clientCertificate does not carry it"},
		{"certificate with credential and basicAuth", func(r *Route) {
			r.Credential = &CredentialRef{SecretRef: SecretRef{Name: "inventory-token"}, Field: "token"}
			r.Inject.BasicAuth = &BasicAuth{Username: "svc"}
		}, ""},
		{"ca only with credential and no header", func(r *Route) {
			r.Credential = &CredentialRef{SecretRef: SecretRef{Name: "inventory-token"}, Field: "token"}
			r.Inject.TLS = &TLSInject{CA: certRef("example-root-ca")}
		}, "inject.tls with only ca does not carry it"},
		{"empty tls", func(r *Route) { r.Inject.TLS = &TLSInject{} }, "inject.tls needs clientCertificate or ca"},
		{"empty certificate name", func(r *Route) { r.Inject.TLS.ClientCertificate = certRef("") },
			"inject.tls.clientCertificate.secretRef.name is required"},
		{"empty ca name", func(r *Route) { r.Inject.TLS.CA = certRef("") },
			"inject.tls.ca.secretRef.name is required"},
		{"bad certificate name", func(r *Route) { r.Inject.TLS.ClientCertificate = certRef("1bad") },
			"inject.tls.clientCertificate.secretRef.name"},
		{"bad ca name", func(r *Route) { r.Inject.TLS.CA = certRef("a/b") },
			"inject.tls.ca.secretRef.name"},
		{"bad credential name keeps its field", func(r *Route) {
			withCred(r)
			r.Credential.SecretRef.Name = "a/b"
		}, "credential.secretRef.name"},
		{"preset with tls", func(r *Route) {
			r.Preset = PresetGitHubToken
			r.Credential = &CredentialRef{SecretRef: SecretRef{Name: "gh-token"}}
		}, "a route with inject.tls takes no preset"},
	} {
		for _, expanded := range []bool{false, true} {
			name := c.name + " as written"
			if expanded {
				name = c.name + " expanded"
			}
			t.Run(name, func(t *testing.T) {
				r := certOnlyRoute()
				c.edit(&r)
				if expanded {
					// setDefaults adds Authorization to headers.remove.
					if r.Inject.Headers == nil {
						r.Inject.Headers = &HeaderInject{}
					}
					r.Inject.Headers.Remove = []string{"Authorization"}
					r.Mode = ModeEndpoint
				}
				var err error
				if expanded {
					err = r.Validate()
				} else {
					err = r.validateWritten()
				}
				if c.want == "" {
					if err != nil {
						t.Fatalf("refused: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("error %v, want %q", err, c.want)
				}
			})
		}
	}

	t.Run("expanded certificate only without Authorization in remove", func(t *testing.T) {
		r := certOnlyRoute()
		err := r.Validate()
		if err == nil || !strings.Contains(err.Error(), "inject.headers.remove must hold Authorization") {
			t.Fatalf("error %v", err)
		}
	})
}

func TestPolicyValidateTLSAsWritten(t *testing.T) {
	blob, err := os.ReadFile(filepath.Join("testdata", "example8-inventory-mtls.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Decode(blob)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("example 8 refused: %v", err)
	}

	doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: a}\nspec:\n  routes:\n" +
		"    - name: github\n      preset: github-token\n" +
		"      credential: {secretRef: {name: gh-token}}\n" +
		"      inject:\n        tls:\n          clientCertificate: {secretRef: {name: c}}\n"
	p, err = Decode([]byte(doc))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	err = p.Validate()
	if err == nil || !strings.Contains(err.Error(), "a route with inject.tls takes no preset") {
		t.Fatalf("Validate = %v", err)
	}
}

// gcpRoute is the gcp preset's route as it is after expansion: it forwards to
// one host per service, so it has no upstream of its own.
func gcpRoute() Route {
	return Route{
		Name:       "gcp",
		Preset:     PresetGCP,
		Mode:       ModeEndpoint,
		Credential: &CredentialRef{SecretRef: SecretRef{Name: "gcp"}},
		Inject: &Inject{Headers: &HeaderInject{
			Set:    []Header{{Name: "Authorization", Value: "Bearer {value}"}},
			Remove: []string{"Authorization"},
		}},
		Guest: &Guest{Env: map[string]string{"BRIG_GCP_URL": "{route.url}"}},
		Services: []Service{
			{Name: "storage", Request: &RequestPolicy{Allow: &RequestAllow{
				Methods: []string{"GET"}, Paths: []string{"/storage/v1/b/*"}}}},
			{Name: "compute"},
		},
	}
}

func TestGCPRouteValidates(t *testing.T) {
	r := gcpRoute()
	if err := r.Validate(); err != nil {
		t.Fatalf("a gcp route with services was refused: %v", err)
	}
	if r.Vends() {
		t.Error("a gcp route vends; it forwards")
	}
}

func TestGCPRouteNeedsAService(t *testing.T) {
	r := gcpRoute()
	r.Services = nil
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "the gcp preset needs at least one service") {
		t.Fatalf("a gcp route with no services: err = %v", err)
	}
}

func TestGCPRouteRefusesAnUpstream(t *testing.T) {
	r := gcpRoute()
	r.Upstream = "https://storage.googleapis.com"
	err := r.Validate()
	want := "the gcp preset takes no upstream; each service is forwarded to <service>.googleapis.com"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("a gcp route with an upstream: err = %v", err)
	}
}

func TestGCPRouteRefusesARouteLevelRequest(t *testing.T) {
	r := gcpRoute()
	r.Request = &RequestPolicy{Allow: &RequestAllow{Methods: []string{"GET"}}}
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "request.allow belongs to each service on a gcp route") {
		t.Fatalf("a gcp route with a route-level request: err = %v", err)
	}
}

func TestGCPServiceMustBeKnown(t *testing.T) {
	r := gcpRoute()
	r.Services = []Service{{Name: "storagex"}}
	err := r.Validate()
	want := `service "storagex" is not one brig wires; known: cloudresourcemanager, compute, iam, logging, storage`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("an unknown service: err = %v", err)
	}
}

func TestGCPServicePathTable(t *testing.T) {
	for name, want := range map[string]string{
		"storage": "storage/v1/", "cloudresourcemanager": "", "compute": "compute/v1/",
		"logging": "", "iam": "",
	} {
		got, ok := GCPServicePath(name)
		if !ok || got != want {
			t.Errorf("GCPServicePath(%q) = %q, %v; want %q, true", name, got, ok, want)
		}
	}
	if p, ok := GCPServicePath("run"); ok || p != "" {
		t.Errorf("GCPServicePath(run) = %q, %v; want \"\", false", p, ok)
	}
	got := strings.Join(GCPServiceNames(), ",")
	if got != "cloudresourcemanager,compute,iam,logging,storage" {
		t.Errorf("GCPServiceNames = %s", got)
	}
}

func TestGCPServiceNamesAreUnique(t *testing.T) {
	r := gcpRoute()
	r.Services = []Service{{Name: "storage"}, {Name: "storage"}}
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), `service "storage" is listed twice`) {
		t.Fatalf("a service listed twice: err = %v", err)
	}
}

// repos is the github-token preset's list; inside a service it would be a
// filter that matches no gcloud request, and a reader would take it to bind.
func TestGCPServiceRefusesRepos(t *testing.T) {
	r := gcpRoute()
	r.Services = []Service{{Name: "storage", Request: &RequestPolicy{
		Allow: &RequestAllow{Repos: []string{"brig-sh/brig"}}}}}
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "request.allow.repos") {
		t.Fatalf("repos inside a service: err = %v", err)
	}
}

func TestGCPServiceRefusesAnEmptyAllow(t *testing.T) {
	r := gcpRoute()
	r.Services = []Service{{Name: "storage", Request: &RequestPolicy{Allow: &RequestAllow{}}}}
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "request.allow lists nothing") {
		t.Fatalf("an empty service allow: err = %v", err)
	}
}

func TestServicesNeedPresetGCP(t *testing.T) {
	for _, preset := range []Preset{"", PresetGitHubToken, PresetAWS} {
		r := customRoute()
		r.Preset = preset
		r.Services = []Service{{Name: "storage"}}
		if preset != "" {
			r.Upstream = ""
		}
		err := r.validateWritten()
		if err == nil || !strings.Contains(err.Error(), "services needs preset: gcp") {
			t.Errorf("services on preset %q: err = %v", preset, err)
		}
	}
}

// brig writes the endpoint overrides from the services, so a guest.env entry
// of that name would be a second, unchecked way to point gcloud at the route.
func TestGCPGuestEnvRefusesAnOverrideName(t *testing.T) {
	r := gcpRoute()
	r.Guest.Env["CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE"] = "{route.url}"
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "brig writes the gcloud endpoint overrides itself") {
		t.Fatalf("an override name in guest.env: err = %v", err)
	}
}

// brig writes the gcloud CA variable for a gcp route. One in the route's own
// guest.env would point gcloud at a second bundle, and Routes would report it
// as a clash of the route with itself.
func TestGCPGuestEnvRefusesTheCAVariable(t *testing.T) {
	r := gcpRoute()
	r.Guest.Env["CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"] = "{route.url}"
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(),
		"guest.env CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE: brig writes the gcloud CA variable itself") {
		t.Fatalf("the CA variable in guest.env: err = %v", err)
	}
}

// brig writes the gcloud token file variable for a gcp route, beside the file
// it names. One in the route's own guest.env would point gcloud at a file
// brig did not write.
func TestGCPGuestEnvRefusesTheTokenFileVariable(t *testing.T) {
	r := gcpRoute()
	r.Guest.Env["CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"] = "{session.token}"
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(),
		"guest.env CLOUDSDK_AUTH_ACCESS_TOKEN_FILE: brig writes the gcloud token file variable itself") {
		t.Fatalf("the token file variable in guest.env: err = %v", err)
	}
}

func TestRouteDeepCopyClonesServices(t *testing.T) {
	r := gcpRoute()
	c := r.DeepCopy()
	c.Services[0].Request.Allow.Paths[0] = "/changed"
	c.Services[0].Name = "changed"
	if got := r.Services[0].Request.Allow.Paths[0]; got != "/storage/v1/b/*" {
		t.Errorf("the original path changed to %q", got)
	}
	if r.Services[0].Name != "storage" {
		t.Errorf("the original service name changed to %q", r.Services[0].Name)
	}
}

func TestDecodeAcceptsServices(t *testing.T) {
	doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: gcp-readonly
spec:
  egress:
    default: deny
  routes:
    - name: gcp
      preset: gcp
      credential:
        secretRef: { name: gcp-creds }
      services:
        - name: storage
          request:
            allow:
              methods: [GET]
              paths: [/storage/v1/b, /storage/v1/b/*, /storage/v1/b/*/o, /storage/v1/b/*/o/*]
        - name: cloudresourcemanager
          request:
            allow:
              methods: [GET]
              paths: [/v1/projects/*, /v3/projects/*]
`
	p, err := Decode([]byte(doc))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	got := p.Spec.Routes[0].Services
	if len(got) != 2 || got[0].Name != "storage" || got[1].Name != "cloudresourcemanager" {
		t.Fatalf("services = %+v", got)
	}
	if got[0].Request == nil || got[0].Request.Allow == nil {
		t.Fatalf("storage has no request.allow: %+v", got[0])
	}
	if paths := got[0].Request.Allow.Paths; len(paths) != 4 || paths[3] != "/storage/v1/b/*/o/*" {
		t.Errorf("storage paths = %v", paths)
	}
}

func TestAtBrigInternal(t *testing.T) {
	for _, c := range []struct {
		mode RouteMode
		want bool
	}{
		{"", true},
		{ModeEndpoint, true},
		{ModeHost, true},
		{"aws-imds", false},
	} {
		if got := c.mode.AtBrigInternal(); got != c.want {
			t.Errorf("RouteMode(%q).AtBrigInternal() = %v, want %v", c.mode, got, c.want)
		}
	}
}

func TestHostRouteNameMustBeADNSLabel(t *testing.T) {
	for _, c := range []struct {
		name string
		want string
	}{
		{"github-", "ends with a dash; a host route name must end with a letter or digit"},
		{strings.Repeat("a", 64), "is 64 characters; a host route name must be 63 or fewer"},
		{"github-api", ""},
	} {
		for _, mode := range []RouteMode{ModeHost, ModeEndpoint} {
			r := customRoute()
			r.Name, r.Mode = c.name, mode
			err := r.Validate()
			if mode == ModeEndpoint || c.want == "" {
				if err != nil {
					t.Errorf("%s route %q: %v", mode, c.name, err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("host route %q: Validate = %v, want %q", c.name, err, c.want)
			}
		}
	}
	if got := HostName("github-api"); got != "github-api.brig.internal" {
		t.Errorf("HostName = %q", got)
	}
}

// gh takes a host name and no URL, so {route.host} is for a host route only.
func TestRouteHostNeedsModeHost(t *testing.T) {
	r := customRoute()
	r.Guest.Env["X"] = "{route.host}"
	want := "guest.env X: {route.host} requires mode: host"
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("{route.host} on an endpoint route: err = %v, want %q", err, want)
	}
	r.Mode = ModeHost
	if err := r.Validate(); err != nil {
		t.Fatalf("{route.host} on a host route: %v", err)
	}
}

// rules replaces methods and paths. Each refusal names what to change, and
// DeepCopy keeps an empty list empty, so the copy is refused too.
func TestRequestAllowRulesRefusesAMalformedRule(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow RequestAllow
		want  string
	}{
		{"empty rules", RequestAllow{Rules: []AllowRule{}}, "request.allow.rules is empty"},
		{"methods beside rules", RequestAllow{Methods: []string{"GET"}, Rules: []AllowRule{{Paths: []string{"/a"}}}},
			"move methods and paths into the rules"},
		{"paths beside rules", RequestAllow{Paths: []string{"/a"}, Rules: []AllowRule{{Methods: []string{"GET"}}}},
			"move methods and paths into the rules"},
		// A rule with no list matches every request, so every other rule's
		// paths would take every method.
		{"a rule with no list", RequestAllow{Rules: []AllowRule{{Methods: []string{"GET"}}, {}}},
			"request.allow.rules[1] lists no methods and no paths"},
		{"a rule with empty methods", RequestAllow{Rules: []AllowRule{{Methods: []string{}, Paths: []string{"/a"}}}},
			"request.allow.rules[0].methods is empty"},
		{"a rule with empty paths", RequestAllow{Rules: []AllowRule{{Methods: []string{"GET"}, Paths: []string{}}}},
			"request.allow.rules[0].paths is empty"},
		{"a lower-case method", RequestAllow{Rules: []AllowRule{{Methods: []string{"get"}}}},
			`request.allow.rules[0].methods "get" is not an HTTP method`},
		{"a path without a slash", RequestAllow{Rules: []AllowRule{{Paths: []string{"a"}}}},
			`request.allow.rules[0].paths "a" does not start with /`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := customRoute()
			r.Request = &RequestPolicy{Allow: &tc.allow}
			err := r.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one with %q", err, tc.want)
			}
			if copied := r.DeepCopy(); copied.Validate() == nil {
				t.Error("DeepCopy made the rules valid")
			}
		})
	}
}

// rules is accepted on a route and in a gcp service, and decodes from YAML.
func TestRequestAllowRulesDecodeAndValidate(t *testing.T) {
	doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: gcs}
spec:
  routes:
    - name: gcp
      preset: gcp
      credential: {secretRef: {name: gcp-creds}}
      services:
        - name: storage
          request:
            allow:
              rules:
                - methods: [GET]
                  paths: [/storage/v1/b/bkt/o/*]
                - methods: [POST, PUT]
                  paths: [/upload/storage/v1/b/bkt/o]
`
	p, err := Decode([]byte(doc))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	got := p.Spec.Routes[0].Services[0].Request.Allow.Rules
	if len(got) != 2 || got[1].Methods[1] != "PUT" || got[1].Paths[0] != "/upload/storage/v1/b/bkt/o" {
		t.Fatalf("rules = %+v", got)
	}
}
